package grants

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// TestExchangeAuthCode_CarriesResource checks that the RFC 8707 resource
// indicator stored on the auth code (set at /auth, see
// server/authflow/response.go's issueCode) reaches the returned
// tokens.Authorization unchanged, so the issuer can bind the access token's
// audience to it.
func TestExchangeAuthCode_CarriesResource(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)

	require.NoError(t, store.CreateConnector(ctx, storage.Connector{ID: "mock", Type: "mock"}))
	conns := connectors.NewCache(store, func(storage.Connector) (connector.Connector, error) {
		return struct{}{}, nil
	})

	client := storage.Client{ID: "client-1"}
	authCode := storage.AuthCode{
		ID:          storage.NewID(),
		ClientID:    client.ID,
		ConnectorID: "mock",
		Scopes:      []string{"openid"},
		Resource:    "https://api.example.com",
		Expiry:      time.Now().Add(time.Minute),
	}
	require.NoError(t, store.CreateAuthCode(ctx, authCode))

	auth, _, err := ExchangeAuthCode(ctx, store, conns, logger, authCode, client)
	require.NoError(t, err)
	require.Equal(t, "https://api.example.com", auth.Resource)
}

// TestExchangeAuthCode_NoResource checks the pre-RFC-8707 shape is unchanged
// when the code carries no resource.
func TestExchangeAuthCode_NoResource(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)

	require.NoError(t, store.CreateConnector(ctx, storage.Connector{ID: "mock", Type: "mock"}))
	conns := connectors.NewCache(store, func(storage.Connector) (connector.Connector, error) {
		return struct{}{}, nil
	})

	client := storage.Client{ID: "client-1"}
	authCode := storage.AuthCode{
		ID:          storage.NewID(),
		ClientID:    client.ID,
		ConnectorID: "mock",
		Scopes:      []string{"openid"},
		Expiry:      time.Now().Add(time.Minute),
	}
	require.NoError(t, store.CreateAuthCode(ctx, authCode))

	auth, _, err := ExchangeAuthCode(ctx, store, conns, logger, authCode, client)
	require.NoError(t, err)
	require.Empty(t, auth.Resource)
}
