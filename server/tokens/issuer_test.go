package tokens

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// decodedClaims is the subset of IDTokenClaims these tests inspect. Audience
// has a custom MarshalJSON (a single-element audience is written as a bare
// string, per OIDC convention) but no corresponding UnmarshalJSON, so it's
// decoded by hand below rather than straight into tokens.Audience.
type decodedClaims struct {
	Audience         any    `json:"aud"`
	AuthorizingParty string `json:"azp,omitempty"`
}

func (c decodedClaims) audience() Audience {
	switch v := c.Audience.(type) {
	case string:
		return Audience{v}
	case []any:
		aud := make(Audience, len(v))
		for i, e := range v {
			aud[i] = e.(string)
		}
		return aud
	default:
		return nil
	}
}

// decodeClaims reads a signed JWT's claims without verifying its signature -
// the issuer's own signer is already exercised elsewhere; these tests only
// care about the claims it put in the payload.
func decodeClaims(t *testing.T, token string) decodedClaims {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "not a compact JWS")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims decodedClaims
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

func newTestIssuer(t *testing.T) (*Issuer, storage.Storage) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)

	issuerURL, err := url.Parse("https://issuer.example.com")
	require.NoError(t, err)

	return NewIssuer(store, sig, *issuerURL, time.Hour, time.Now, logger), store
}

func testAuthorization() Authorization {
	return Authorization{
		Client:        storage.Client{ID: "client-1"},
		Claims:        storage.Claims{UserID: "u1", Username: "alice", Email: "alice@example.com"},
		Scopes:        []string{"openid", "email", "offline_access"},
		ConnectorID:   "mock",
		Nonce:         "n",
		ConnectorData: []byte(`{"conn":"data"}`),
	}
}

func TestIssuerIssue(t *testing.T) {
	ctx := t.Context()
	iss, store := newTestIssuer(t)
	auth := testAuthorization()

	// With refresh requested: access + id + refresh, and the refresh token is persisted.
	ts, err := iss.Issue(ctx, auth, "", true)
	require.NoError(t, err)
	require.NotEmpty(t, ts.AccessToken)
	require.NotEmpty(t, ts.IDToken)
	require.NotEmpty(t, ts.RefreshToken)

	var rt internal.RefreshToken
	require.NoError(t, internal.Unmarshal(ts.RefreshToken, &rt))
	stored, err := store.GetRefresh(ctx, rt.RefreshId)
	require.NoError(t, err)
	require.Equal(t, "client-1", stored.ClientID)
	require.Equal(t, "mock", stored.ConnectorID)
	require.Equal(t, auth.ConnectorData, stored.ConnectorData)

	sess, err := store.GetOfflineSessions(ctx, "u1", "mock")
	require.NoError(t, err)
	require.Contains(t, sess.Refresh, "client-1")

	// Without refresh: access + id only.
	ts2, err := iss.Issue(ctx, auth, "", false)
	require.NoError(t, err)
	require.NotEmpty(t, ts2.AccessToken)
	require.NotEmpty(t, ts2.IDToken)
	require.Empty(t, ts2.RefreshToken)
}

// TestIssuerTokenTypes checks that only a client in TypedAccessTokenClients
// gets access tokens typed at+jwt, and that ID tokens never carry a typ.
func TestIssuerTokenTypes(t *testing.T) {
	headerType := func(token string) (any, bool) {
		jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)
		typ, ok := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType]
		return typ, ok
	}

	iss, _ := newTestIssuer(t)

	ts, err := iss.Issue(t.Context(), testAuthorization(), "", false)
	require.NoError(t, err)
	_, ok := headerType(ts.AccessToken)
	require.False(t, ok, "access token has a typ without TypedAccessTokenClients")
	_, ok = headerType(ts.IDToken)
	require.False(t, ok, "ID token has a typ")

	iss.TypedAccessTokenClients = map[string]bool{"client-1": true}

	ts, err = iss.Issue(t.Context(), testAuthorization(), "", false)
	require.NoError(t, err)
	typ, ok := headerType(ts.AccessToken)
	require.True(t, ok, "selected client's access token has no typ")
	require.Equal(t, "at+jwt", typ)
	_, ok = headerType(ts.IDToken)
	require.False(t, ok, "selected client's ID token has a typ")

	other := testAuthorization()
	other.Client = storage.Client{ID: "client-2"}
	ts, err = iss.Issue(t.Context(), other, "", false)
	require.NoError(t, err)
	_, ok = headerType(ts.AccessToken)
	require.False(t, ok, "another client's access token has a typ")
}

// TestIssuerResourceIndicator checks that RFC 8707's resource indicator
// narrows the access token's audience and leaves the ID token's untouched.
func TestIssuerResourceIndicator(t *testing.T) {
	iss, _ := newTestIssuer(t)

	auth := testAuthorization()
	auth.Resource = "https://api.example.com"

	ts, err := iss.Issue(t.Context(), auth, "", false)
	require.NoError(t, err)

	atClaims := decodeClaims(t, ts.AccessToken)
	require.Equal(t, Audience{"https://api.example.com"}, atClaims.audience())
	require.Empty(t, atClaims.AuthorizingParty, "a single-resource audience needs no azp")

	idClaims := decodeClaims(t, ts.IDToken)
	require.Equal(t, Audience{"client-1"}, idClaims.audience(), "ID token audience must always be the client, never the resource")
}

// TestIssuerNoResourceIndicator checks the pre-RFC-8707 behavior is unchanged
// when the client supplied no resource.
func TestIssuerNoResourceIndicator(t *testing.T) {
	iss, _ := newTestIssuer(t)

	ts, err := iss.Issue(t.Context(), testAuthorization(), "", false)
	require.NoError(t, err)

	atClaims := decodeClaims(t, ts.AccessToken)
	require.Equal(t, Audience{"client-1"}, atClaims.audience())
}
