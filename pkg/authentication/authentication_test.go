package authentication_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/zitadel-go/v3/pkg/authentication"
	"github.com/zitadel/zitadel-go/v3/pkg/authentication/internal"
	zitadeloidc "github.com/zitadel/zitadel-go/v3/pkg/authentication/oidc"
	"github.com/zitadel/zitadel-go/v3/pkg/zitadel"
)

type testContext = *zitadeloidc.UserInfoContext[*oidc.IDTokenClaims, *oidc.UserInfo]

func generateEncryptionKey() string {
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	return hex.EncodeToString(key)
}

func newAuthContext(subject string) testContext {
	return &zitadeloidc.UserInfoContext[*oidc.IDTokenClaims, *oidc.UserInfo]{
		UserInfo: &oidc.UserInfo{Subject: subject},
		Tokens:   &oidc.Tokens[*oidc.IDTokenClaims]{IDToken: "id-token"},
	}
}

type stubHandler struct {
	callbackCtx testContext
	logoutURI   string
	encKey      string
}

func (h *stubHandler) Authenticate(_ http.ResponseWriter, _ *http.Request, _ string) {}

func (h *stubHandler) Callback(_ http.ResponseWriter, _ *http.Request) (testContext, string) {
	state, _ := (&authentication.State{RequestedURI: "/dashboard"}).Encrypt(h.encKey)
	if h.callbackCtx != nil {
		return h.callbackCtx, state
	}
	return newAuthContext("user-123"), state
}

func (h *stubHandler) Logout(_ http.ResponseWriter, _ *http.Request, _ testContext, _, redirectURI string) {
	h.logoutURI = redirectURI
}

type emptyStateHandler struct {
	callbackCtx testContext
	encKey      string
}

func (h *emptyStateHandler) Authenticate(_ http.ResponseWriter, _ *http.Request, _ string) {}

func (h *emptyStateHandler) Callback(_ http.ResponseWriter, _ *http.Request) (testContext, string) {
	state, _ := (&authentication.State{RequestedURI: ""}).Encrypt(h.encKey)
	return h.callbackCtx, state
}

func (h *emptyStateHandler) Logout(_ http.ResponseWriter, _ *http.Request, _ testContext, _, _ string) {
}

func TestSessionHandling(t *testing.T) {
	encKey := generateEncryptionKey()
	authCtx := newAuthContext("test-user")

	handler := &stubHandler{callbackCtx: authCtx, encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	t.Run("custom session store", func(t *testing.T) {
		sessions := internal.NewMockSessionStore[testContext]()
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithSessionStore[testContext](sessions),
		)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		auth.ServeHTTP(rec, req)

		assert.True(t, sessions.SetCalled)
	})

	t.Run("stateful session lookup", func(t *testing.T) {
		sessions := internal.NewMockSessionStore[testContext]()
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithSessionStore[testContext](sessions),
		)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		auth.ServeHTTP(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		cookie := rec.Result().Cookies()[0]
		auth2, _ := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithSessionStore[testContext](sessions),
		)
		req2 := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req2.AddCookie(cookie)
		_, err = auth2.IsAuthenticated(req2)

		require.NoError(t, err)
		assert.True(t, sessions.GetCalled)
	})

	t.Run("stateless cookie session", func(t *testing.T) {
		sessions := internal.NewMockSessionStore[testContext]()
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithCookieSession[testContext](),
		)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		auth.ServeHTTP(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		cookie := rec.Result().Cookies()[0]
		auth2, _ := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithCookieSession[testContext](),
		)
		req2 := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req2.AddCookie(cookie)
		ctx, err := auth2.IsAuthenticated(req2)

		require.NoError(t, err)
		assert.Equal(t, authCtx.GetUserInfo().GetSubject(), ctx.GetUserInfo().GetSubject())
		assert.False(t, sessions.GetCalled)
	})
}

type sessionCtxKey struct{}

type legacySessionStore struct {
	setCalls int
	getCalls int
	store    map[string]testContext
}

func (s *legacySessionStore) Set(id string, session testContext) error {
	s.setCalls++
	s.store[id] = session
	return nil
}

func (s *legacySessionStore) Get(id string) (testContext, error) {
	s.getCalls++
	session, ok := s.store[id]
	if !ok {
		return nil, errors.New("session not found")
	}
	return session, nil
}

type ctxCapturingSessionStore struct {
	setCtx          context.Context
	getCtx          context.Context
	setContextCalls int
	getContextCalls int
	legacyCalls     int
	store           map[string]testContext
}

func (s *ctxCapturingSessionStore) Set(string, testContext) error {
	s.legacyCalls++
	return errors.New("Sessions.Set called")
}

func (s *ctxCapturingSessionStore) Get(string) (testContext, error) {
	s.legacyCalls++
	return nil, errors.New("Sessions.Get called")
}

func (s *ctxCapturingSessionStore) SetContext(ctx context.Context, id string, session testContext) error {
	s.setContextCalls++
	s.setCtx = ctx
	s.store[id] = session
	return nil
}

func (s *ctxCapturingSessionStore) GetContext(ctx context.Context, id string) (testContext, error) {
	s.getContextCalls++
	s.getCtx = ctx
	session, ok := s.store[id]
	if !ok {
		return nil, errors.New("session not found")
	}
	return session, nil
}

var (
	_ authentication.Sessions[testContext]           = (*legacySessionStore)(nil)
	_ authentication.Sessions[testContext]           = (*ctxCapturingSessionStore)(nil)
	_ authentication.ContextualSessions[testContext] = (*ctxCapturingSessionStore)(nil)
)

func TestLegacySessionStoreStillWorks(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &stubHandler{callbackCtx: newAuthContext("user"), encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	store := &legacySessionStore{store: make(map[string]testContext)}
	auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
		authentication.WithSessionStore[testContext](store),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	auth.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/callback", nil))
	require.Equal(t, http.StatusFound, rec.Code)
	require.Equal(t, 1, store.setCalls)
	require.Equal(t, 0, store.getCalls)

	cookie := rec.Result().Cookies()[0]
	lookupReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	lookupReq.AddCookie(cookie)
	got, err := auth.IsAuthenticated(lookupReq)
	require.NoError(t, err)
	assert.Equal(t, "user", got.GetUserInfo().GetSubject())
	assert.Equal(t, 1, store.getCalls)
}

// TestSessionStoreReceivesRequestContext asserts that a store implementing
// ContextualSessions receives the HTTP request context, and that the original
// Sessions methods are not used for that store.
func TestSessionStoreReceivesRequestContext(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &stubHandler{callbackCtx: newAuthContext("user"), encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	store := &ctxCapturingSessionStore{store: make(map[string]testContext)}
	auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
		authentication.WithSessionStore[testContext](store),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	callbackReq := httptest.NewRequest(http.MethodGet, "/auth/callback", nil).
		WithContext(context.WithValue(context.Background(), sessionCtxKey{}, "callback-ctx"))
	auth.ServeHTTP(rec, callbackReq)
	require.Equal(t, http.StatusFound, rec.Code)
	require.Equal(t, 1, store.setContextCalls)
	require.Equal(t, 0, store.legacyCalls)
	require.NotNil(t, store.setCtx)
	assert.Equal(t, "callback-ctx", store.setCtx.Value(sessionCtxKey{}))

	cookie := rec.Result().Cookies()[0]
	lookupReq := httptest.NewRequest(http.MethodGet, "/protected", nil).
		WithContext(context.WithValue(context.Background(), sessionCtxKey{}, "lookup-ctx"))
	lookupReq.AddCookie(cookie)

	_, err = auth.IsAuthenticated(lookupReq)
	require.NoError(t, err)
	require.Equal(t, 1, store.getContextCalls)
	require.Equal(t, 0, store.legacyCalls)
	require.NotNil(t, store.getCtx)
	assert.Equal(t, "lookup-ctx", store.getCtx.Value(sessionCtxKey{}))
}

func newExpiredAuthContext(subject string) testContext {
	return &zitadeloidc.UserInfoContext[*oidc.IDTokenClaims, *oidc.UserInfo]{
		UserInfo: &oidc.UserInfo{Subject: subject},
		Tokens: &oidc.Tokens[*oidc.IDTokenClaims]{
			IDToken: "id-token",
			IDTokenClaims: &oidc.IDTokenClaims{
				TokenClaims: oidc.TokenClaims{
					Expiration: oidc.FromTime(time.Now().Add(-time.Hour)),
				},
			},
		},
	}
}

// TestIsAuthenticated_ExpiredSession asserts that a session which was valid when it was
// stored, but has since expired, is rejected instead of being treated as still authenticated.
func TestIsAuthenticated_ExpiredSession(t *testing.T) {
	handler := &stubHandler{}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	t.Run("stateful session lookup", func(t *testing.T) {
		encKey := generateEncryptionKey()
		sessions := authentication.NewInMemorySessions[testContext]()
		sessionID := uuid.NewString()
		require.NoError(t, sessions.Set(sessionID, newExpiredAuthContext("test-user")))

		auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithSessionStore(sessions),
		)
		require.NoError(t, err)

		cookieVal, err := crypto.EncryptAES(sessionID, encKey)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: "zitadel.session", Value: cookieVal})

		_, err = auth.IsAuthenticated(req)

		assert.ErrorIs(t, err, authentication.ErrNoSession)
	})

	t.Run("stateless cookie session", func(t *testing.T) {
		encKey := generateEncryptionKey()
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
			authentication.WithCookieSession[testContext](),
		)
		require.NoError(t, err)

		data, err := json.Marshal(newExpiredAuthContext("test-user"))
		require.NoError(t, err)
		cookieVal, err := crypto.EncryptAES(string(data), encKey)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: "zitadel.session", Value: cookieVal})

		_, err = auth.IsAuthenticated(req)

		assert.ErrorIs(t, err, authentication.ErrNoSession)
	})
}

func newAuthContextWithExpiry(subject string, exp time.Time) testContext {
	return &zitadeloidc.UserInfoContext[*oidc.IDTokenClaims, *oidc.UserInfo]{
		UserInfo: &oidc.UserInfo{Subject: subject},
		Tokens: &oidc.Tokens[*oidc.IDTokenClaims]{
			IDToken: "id-token",
			IDTokenClaims: &oidc.IDTokenClaims{
				TokenClaims: oidc.TokenClaims{
					Expiration: oidc.FromTime(exp),
				},
			},
		},
	}
}

// TestCallback_CookieMaxAge asserts that the session cookie's Max-Age matches
// the remaining lifetime of the ID token.
func TestCallback_CookieMaxAge(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &stubHandler{encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	t.Run("no expiry", func(t *testing.T) {
		handler.callbackCtx = newAuthContext("test-user")
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		auth.ServeHTTP(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		cookie := rec.Result().Cookies()[0]
		assert.Equal(t, 0, cookie.MaxAge)
	})

	t.Run("expires in one hour", func(t *testing.T) {
		handler.callbackCtx = newAuthContextWithExpiry("test-user", time.Now().Add(time.Hour))
		auth, err := authentication.New(context.Background(), nil, encKey, initHandler)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		auth.ServeHTTP(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		cookie := rec.Result().Cookies()[0]
		assert.InDelta(t, 3600, cookie.MaxAge, 2)
	})
}

func TestLogout(t *testing.T) {
	tests := []struct {
		name        string
		customURI   string
		requestURL  string
		expectedURI string
	}{
		{
			name:        "custom redirect URI",
			customURI:   "https://app.example.com/signed-out",
			requestURL:  "/auth/logout",
			expectedURI: "https://app.example.com/signed-out",
		},
		{
			name:        "default redirect URI",
			requestURL:  "https://example.com/auth/logout",
			expectedURI: "https://example.com/",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			encKey := generateEncryptionKey()
			handler := &stubHandler{encKey: encKey}
			initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
				return handler, nil
			}

			sessions := authentication.NewInMemorySessions[testContext]()
			sessionID := uuid.NewString()
			_ = sessions.Set(sessionID, newAuthContext("user"))

			opts := []authentication.Option[testContext]{
				authentication.WithSessionStore(sessions),
				authentication.WithSessionCookieName[testContext]("sid"),
			}
			if tc.customURI != "" {
				opts = append(opts, authentication.WithPostLogoutRedirectURI[testContext](tc.customURI))
			}

			auth, err := authentication.New(context.Background(), nil, encKey, initHandler, opts...)
			require.NoError(t, err)

			cookieVal, _ := crypto.EncryptAES(sessionID, encKey)
			req := httptest.NewRequest(http.MethodGet, tc.requestURL, nil)
			req.AddCookie(&http.Cookie{Name: "sid", Value: cookieVal})

			auth.ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, tc.expectedURI, handler.logoutURI)
		})
	}
}

func TestCallbackRedirectsToRootOnEmptyURI(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &emptyStateHandler{
		callbackCtx: newAuthContext("user"),
		encKey:      encKey,
	}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
		authentication.WithCookieSession[testContext](),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
	auth.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "/", rec.Header().Get("Location"))
}

func TestOnAuthenticated(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &stubHandler{callbackCtx: newAuthContext("user"), encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	var called bool
	auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
		authentication.WithOnAuthenticated(func(_ context.Context, _ testContext) error {
			called = true
			return nil
		}),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
	auth.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusFound, rec.Code)
	assert.True(t, called)
}

func TestOnAuthenticatedError(t *testing.T) {
	encKey := generateEncryptionKey()
	handler := &stubHandler{callbackCtx: newAuthContext("user"), encKey: encKey}
	initHandler := func(_ context.Context, _ *zitadel.Zitadel) (authentication.Handler[testContext], error) {
		return handler, nil
	}

	auth, err := authentication.New(context.Background(), nil, encKey, initHandler,
		authentication.WithOnAuthenticated(func(_ context.Context, _ testContext) error {
			return fmt.Errorf("hook failed")
		}),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
	auth.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestStateEncryptionError(t *testing.T) {
	s := &authentication.State{RequestedURI: "/test"}
	_, err := s.Encrypt("bad-key")
	assert.Error(t, err)
}
