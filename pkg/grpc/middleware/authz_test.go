package middleware_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zitadel/zitadel-go/v3/pkg/authorization"
	"github.com/zitadel/zitadel-go/v3/pkg/authorization/oauth"
	"github.com/zitadel/zitadel-go/v3/pkg/grpc/middleware"
	"github.com/zitadel/zitadel-go/v3/pkg/zitadel"
)

const testMethod = "/zitadel.example.v1.ExampleService/List"

// TestInterceptor_Unary_IntrospectionOutage drives the whole authorization chain, from
// the interceptor down to a real introspection call, against an instance whose introspection
// endpoint is failing. A valid caller must get a retryable Unavailable rather than
// PermissionDenied, which says the call will never succeed.
func TestInterceptor_Unary_IntrospectionOutage(t *testing.T) {
	for _, code := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			interceptor := middleware.New(failingIntrospection(t, code), map[string][]authorization.CheckOption{
				testMethod: {},
			})

			var handlerCalled bool
			handler := func(ctx context.Context, req any) (any, error) {
				handlerCalled = true
				return nil, nil
			}

			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(authorization.HeaderName, "Bearer some-access-token"))
			_, err := interceptor.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: testMethod}, handler)

			require.Error(t, err)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.False(t, handlerCalled)
		})
	}
}

// TestInterceptor_Unary_InvalidToken verifies that a rejected token still results in
// Unauthenticated, so that the outage handling does not swallow the regular case.
func TestInterceptor_Unary_InvalidToken(t *testing.T) {
	interceptor := middleware.New(failingIntrospection(t, http.StatusUnauthorized), map[string][]authorization.CheckOption{
		testMethod: {},
	})

	handler := func(ctx context.Context, req any) (any, error) {
		return nil, nil
	}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(authorization.HeaderName, "Bearer some-access-token"))
	_, err := interceptor.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: testMethod}, handler)

	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

// failingIntrospection starts an instance which serves a discovery document but answers
// every introspection request with the given status, and returns an authorizer for it.
func failingIntrospection(t *testing.T, httpStatus int) *authorization.Authorizer[*oauth.IntrospectionContext] {
	t.Helper()

	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"token_endpoint":         issuer + "/oauth/v2/token",
			"introspection_endpoint": issuer + "/oauth/v2/introspect",
		})
	})
	mux.HandleFunc("/oauth/v2/introspect", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the instance is down", httpStatus)
	})

	server := httptest.NewUnstartedServer(mux)
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	issuer = "http://" + server.Listener.Addr().String()
	server.Start()
	t.Cleanup(server.Close)

	authorizer, err := authorization.New(context.Background(),
		zitadel.New(host, zitadel.WithInsecure(port)),
		oauth.WithIntrospection[*oauth.IntrospectionContext](
			oauth.ClientIDSecretIntrospectionAuthentication("client-id", "client-secret"),
		),
	)
	require.NoError(t, err)
	return authorizer
}
