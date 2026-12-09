package authflow

// dispatch_test.go covers the security fix for the DCR + skipApprovalScreen
// confused-deputy gap: a dynamically (self-)registered client (RFC 7591
// POST /register) must always show the consent screen, regardless of the
// server-wide SkipApproval setting, because its name/redirect URI are
// entirely self-asserted and never reviewed.

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
)

// newDispatchFixture creates a client and a pending, logged-in auth request
// for it, ready to hand to dispatch directly.
func newDispatchFixture(t *testing.T, s *testServer, client storage.Client) storage.AuthRequest {
	t.Helper()
	ctx := t.Context()

	require.NoError(t, s.Storage.CreateClient(ctx, client))

	authReq := storage.AuthRequest{
		ID:            storage.NewID(),
		ClientID:      client.ID,
		ConnectorID:   "mock",
		Scopes:        []string{"openid", "email", "groups"},
		RedirectURI:   client.RedirectURIs[0],
		ResponseTypes: []string{"code"},
		LoggedIn:      true,
		Claims:        storage.Claims{UserID: "user-1", Username: "victim", Email: "victim@example.com"},
		HMACKey:       storage.NewHMACKey(crypto.SHA256),
		Expiry:        s.Now().Add(10 * time.Minute),
	}
	require.NoError(t, s.Storage.CreateAuthRequest(ctx, authReq))
	return authReq
}

func TestDispatch_DynamicClientForcesApprovalEvenWhenSkipApprovalIsSet(t *testing.T) {
	_, s := newTestHandler(t, func(c *testFlowConfig) { c.SkipApproval = true })

	authReq := newDispatchFixture(t, s, storage.Client{
		ID: "dcr-client", Public: true, Dynamic: true,
		RedirectURIs: []string{"https://attacker.example/callback"},
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	s.dispatch(w, r, authReq, false)

	loc := w.Header().Get("Location")
	assert.Contains(t, loc, "/approval",
		"a dynamically (self-)registered client must always show the consent screen, even though "+
			"the server skips it by default — otherwise a DCR client could silently obtain a code "+
			"for the user with nothing on screen to show who is asking")
	assert.NotContains(t, loc, "attacker.example",
		"the browser must not be redirected straight to the client's own redirect URI")
}

func TestDispatch_StaticClientStillSkipsApprovalWhenConfigured(t *testing.T) {
	_, s := newTestHandler(t, func(c *testFlowConfig) { c.SkipApproval = true })

	authReq := newDispatchFixture(t, s, storage.Client{
		ID: "static-client", Public: true, // Dynamic left false: operator-provisioned.
		RedirectURIs: []string{"https://app.example/callback"},
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	s.dispatch(w, r, authReq, false)

	loc := w.Header().Get("Location")
	assert.Contains(t, loc, "https://app.example/callback",
		"a statically provisioned (non-Dynamic) client keeps the pre-existing skip-approval behavior")
	assert.NotContains(t, loc, "/approval")
}

func TestDispatch_DynamicClientStillRequiresApprovalWhenSkipApprovalIsOff(t *testing.T) {
	_, s := newTestHandler(t, func(c *testFlowConfig) { c.SkipApproval = false })

	authReq := newDispatchFixture(t, s, storage.Client{
		ID: "dcr-client-2", Public: true, Dynamic: true,
		RedirectURIs: []string{"https://attacker.example/callback"},
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	s.dispatch(w, r, authReq, false)

	loc := w.Header().Get("Location")
	assert.Contains(t, loc, "/approval", "unchanged behavior when the server already requires consent for everyone")
}

// TestDispatch_UnresolvableClientKeepsServersConfiguredSetting covers a
// client lookup that fails (unknown ClientID, or a storage hiccup): the
// dispatcher only overrides the server's skipApproval setting on a positive
// Dynamic match, so a lookup failure falls back to the operator's own
// setting rather than forcing approval. This is deliberate, not merely
// lenient -- the DCR confused-deputy attack this guards against requires
// the attacker's self-registered client to actually resolve (it has to, to
// complete the flow at all), so a client that *doesn't* resolve is not part
// of that attack surface. It also matches real callers (e.g. the password
// and connector-callback login paths) whose auth requests are not always
// expected to carry a resolvable ClientID.
func TestDispatch_UnresolvableClientKeepsServersConfiguredSetting(t *testing.T) {
	_, s := newTestHandler(t, func(c *testFlowConfig) { c.SkipApproval = true })
	ctx := t.Context()

	authReq := storage.AuthRequest{
		ID:            storage.NewID(),
		ClientID:      "does-not-exist",
		ConnectorID:   "mock",
		Scopes:        []string{"openid"},
		RedirectURI:   "https://app.example/callback",
		ResponseTypes: []string{"code"},
		LoggedIn:      true,
		Claims:        storage.Claims{UserID: "user-1", Username: "victim", Email: "victim@example.com"},
		HMACKey:       storage.NewHMACKey(crypto.SHA256),
		Expiry:        s.Now().Add(10 * time.Minute),
	}
	require.NoError(t, s.Storage.CreateAuthRequest(ctx, authReq))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	s.dispatch(w, r, authReq, false)

	loc := w.Header().Get("Location")
	assert.Contains(t, loc, "https://app.example/callback",
		"an unresolvable client falls back to the server's configured skipApproval setting, unchanged")
	assert.NotContains(t, loc, "/approval")
}
