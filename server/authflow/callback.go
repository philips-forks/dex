package authflow

// callback.go implements the connector callback mechanism: the return leg of
// redirect-based connectors (OAuth2 callback and SAML POST binding).

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/gorilla/mux"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

// hsdpStateCookie carries the auth request ID for connectors whose upstream
// redirect drops the "state"/"RelayState" parameter (see StateViaCookie).
const hsdpStateCookie = "hsdp_state"

func (h *Handler) handleConnectorCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var authID string
	switch r.Method {
	case http.MethodGet: // OAuth2 callback
		if authID = r.URL.Query().Get("state"); authID == "" {
			if cookie, err := r.Cookie(hsdpStateCookie); err == nil && cookie.Value != "" {
				authID = cookie.Value
			} else {
				h.renderError(r, w, http.StatusBadRequest, "User session error.")
				return
			}
		}
	case http.MethodPost: // SAML POST binding
		if authID = r.PostFormValue("RelayState"); authID == "" {
			if cookie, err := r.Cookie(hsdpStateCookie); err == nil && cookie.Value != "" {
				authID = cookie.Value
			} else {
				h.renderError(r, w, http.StatusBadRequest, "User session error.")
				return
			}
		}
	default:
		h.renderError(r, w, http.StatusBadRequest, "Method not supported")
		return
	}

	if cookie, err := r.Cookie(hsdpStateCookie); err == nil && cookie.Value != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     hsdpStateCookie,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})
	}

	authReq, err := h.Storage.GetAuthRequest(ctx, authID)
	if err != nil {
		if err == storage.ErrNotFound {
			h.Logger.ErrorContext(r.Context(), "invalid 'state' parameter provided", "err", err)
			h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
			return
		}
		h.Logger.ErrorContext(r.Context(), "failed to get auth request", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Database error.")
		return
	}

	connID, err := url.PathUnescape(mux.Vars(r)["connector"])
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to parse connector", "err", err)
		h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
		return
	} else if connID != "" && connID != authReq.ConnectorID {
		h.Logger.ErrorContext(r.Context(), "connector mismatch: callback triggered for different connector than authentication start", "authentication_start_connector_id", authReq.ConnectorID, "connector_id", connID)
		h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
		return
	}

	conn, err := h.Connectors.Get(ctx, authReq.ConnectorID)
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to get connector", "connector_id", authReq.ConnectorID, "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Requested resource does not exist.")
		return
	}

	var identity connector.Identity
	switch conn := conn.Connector.(type) {
	case connector.CallbackConnector:
		if r.Method != http.MethodGet {
			h.Logger.ErrorContext(r.Context(), "SAML request mapped to OAuth2 connector")
			h.renderError(r, w, http.StatusBadRequest, "Invalid request")
			return
		}
		identity, err = conn.HandleCallback(h.scopesForConnector(ctx, authReq), authReq.ConnectorData, r)
	case connector.SAMLConnector:
		if r.Method != http.MethodPost {
			h.Logger.ErrorContext(r.Context(), "OAuth2 request mapped to SAML connector")
			h.renderError(r, w, http.StatusBadRequest, "Invalid request")
			return
		}
		identity, err = conn.HandlePOST(h.scopesForConnector(ctx, authReq), r.PostFormValue("SAMLResponse"), authReq.ID)
	default:
		h.renderError(r, w, http.StatusInternalServerError, "Requested resource does not exist.")
		return
	}

	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to authenticate", "err", err)
		var groupsErr *connector.UserNotInRequiredGroupsError
		if errors.As(err, &groupsErr) {
			h.renderError(r, w, http.StatusForbidden, ErrMsgNotInRequiredGroups)
		} else {
			h.renderError(r, w, http.StatusInternalServerError, ErrMsgAuthenticationFailed)
		}
		return
	}

	authReq, err = h.finalizeLogin(ctx, identity, authReq, conn.Connector)
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to finalize login", "err", err)
		var groupsErr *connector.UserNotInRequiredGroupsError
		if errors.As(err, &groupsErr) {
			h.renderError(r, w, http.StatusForbidden, ErrMsgNotInRequiredGroups)
		} else {
			h.renderError(r, w, http.StatusInternalServerError, "Login error.")
		}
		return
	}

	// Connector callbacks don't render the remember_me checkbox, so we use the server default.
	// The password login handler reads r.FormValue("remember_me") from the submitted form instead.
	rememberMe := h.Sessions.RememberMeDefault()
	if err := h.Sessions.CreateOrUpdateAuthSession(ctx, r, w, h.sessionAuthRequest(ctx, authReq, conn.Connector), rememberMe != nil && *rememberMe); err != nil {
		h.Logger.ErrorContext(ctx, "failed to create/update auth session", "err", err)
	}

	http.Redirect(w, r, h.buildContinueURL(authReq), http.StatusSeeOther)
}
