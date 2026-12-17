package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	oidcclient "github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/zitadel-go/v3/pkg/client/internal/testidp"
	"github.com/zitadel/zitadel-go/v3/pkg/zitadel"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestClient_TransportConfiguration_Table(t *testing.T) {
	tests := []struct {
		name             string
		useTLS           bool
		clientOptsFunc   func(host string, port uint16) []zitadel.Option
		expectError      bool
		expectHTTPHeader bool
		expectGRPCHeader bool
	}{
		{
			name:   "1_InsecureSkipVerify_Success",
			useTLS: true,
			clientOptsFunc: func(host string, port uint16) []zitadel.Option {
				return []zitadel.Option{
					zitadel.WithPort(port),
					zitadel.WithInsecureSkipVerifyTLS(),
				}
			},
			expectError: false,
		},
		{
			name:   "2_Plaintext_HTTP_Success",
			useTLS: false,
			clientOptsFunc: func(host string, port uint16) []zitadel.Option {
				return []zitadel.Option{
					zitadel.WithInsecure(strconv.Itoa(int(port))),
				}
			},
			expectError: false,
		},
		{
			name:   "3_CustomHeaders_Propagate",
			useTLS: true,
			clientOptsFunc: func(host string, port uint16) []zitadel.Option {
				return []zitadel.Option{
					zitadel.WithPort(port),
					zitadel.WithInsecureSkipVerifyTLS(),
					zitadel.WithTransportHeader("x-foo", "bar"),
				}
			},
			expectError:      false,
			expectHTTPHeader: true,
			expectGRPCHeader: true,
		},
		{
			name:   "4_DefaultSecure_FailsOnSelfSigned",
			useTLS: true,
			clientOptsFunc: func(host string, port uint16) []zitadel.Option {
				return []zitadel.Option{
					zitadel.WithPort(port),
				}
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var server *httptest.Server
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.expectHTTPHeader {
					assert.Equal(t, "bar", r.Header.Get("x-foo"))
				}
				w.WriteHeader(http.StatusOK)
			})

			if tt.useTLS {
				server = httptest.NewTLSServer(handler)
			} else {
				server = httptest.NewServer(handler)
			}
			defer server.Close()

			listener, err := net.Listen("tcp", "localhost:0")
			require.NoError(t, err)

			var srvOpts []grpc.ServerOption
			if tt.useTLS {
				cert := server.TLS.Certificates[0]
				srvOpts = append(srvOpts, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}})))
			}

			srvOpts = append(srvOpts, grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
				if tt.expectGRPCHeader {
					md, _ := metadata.FromIncomingContext(ctx)
					vals := md.Get("x-foo")
					if assert.NotEmpty(t, vals) {
						assert.Equal(t, "bar", vals[0])
					}
				}
				return handler(ctx, req)
			}))

			grpcServer := grpc.NewServer(srvOpts...)
			go func() { _ = grpcServer.Serve(listener) }()
			defer grpcServer.Stop()

			host, portStr, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(portStr)

			opts := tt.clientOptsFunc(host, uint16(port))

			mockSource := func(ctx context.Context, issuer string) (oauth2.TokenSource, error) {
				httpClient, ok := ctx.Value(oauth2.HTTPClient).(*http.Client)
				if !ok {
					httpClient = http.DefaultClient
				}

				req, _ := http.NewRequest("GET", server.URL, nil)
				resp, err := httpClient.Do(req)
				if err != nil {
					return nil, err
				}
				assert.NoError(t, resp.Body.Close())
				return nil, nil
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			c, err := New(ctx, zitadel.New(host, opts...),
				WithAuth(mockSource),
				//nolint:staticcheck // WithBlock is used in tests to ensure connection attempts block as expected.
				WithGRPCDialOptions(grpc.WithBlock()),
			)

			if tt.expectError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)

				err = c.connection.Invoke(ctx, "/test.Service/TestMethod", nil, nil)
				if err != nil {
					st, ok := status.FromError(err)
					require.True(t, ok)
					assert.Equal(t, codes.Unimplemented, st.Code())
				} else {
					assert.NoError(t, err)
				}

				require.NoError(t, c.Close())
			}
		})
	}
}

func TestClient_GetValidToken(t *testing.T) {
	tests := []struct {
		name          string
		tokenSource   oauth2.TokenSource
		expectedToken string
		expectedError bool
	}{
		{
			name: "valid_token",
			tokenSource: oauth2.StaticTokenSource(&oauth2.Token{
				AccessToken: "test-token-123",
				TokenType:   "Bearer",
			}),
			expectedToken: "test-token-123",
			expectedError: false,
		},
		{
			name:          "nil_token_source",
			tokenSource:   nil,
			expectedToken: "",
			expectedError: false,
		},
		{
			name: "token_source_error",
			tokenSource: &mockTokenSource{
				token: nil,
				err:   errors.New("token generation failed"),
			},
			expectedToken: "",
			expectedError: true,
		},
		{
			name: "empty_token",
			tokenSource: oauth2.StaticTokenSource(&oauth2.Token{
				AccessToken: "",
				TokenType:   "Bearer",
			}),
			expectedToken: "",
			expectedError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{
				tokenSource: tt.tokenSource,
			}

			token, err := client.GetValidToken()

			if tt.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expectedToken, token)
			}
		})
	}
}

type mockTokenSource struct {
	token *oauth2.Token
	err   error
	calls int
}

func (m *mockTokenSource) Token() (*oauth2.Token, error) {
	m.calls++
	return m.token, m.err
}

func TestClient_TokenSourceReused(t *testing.T) {
	underlyingSource := &mockTokenSource{
		token: &oauth2.Token{
			AccessToken: "cached-token-123",
			Expiry:      time.Now().Add(1 * time.Hour),
		},
	}
	initCount := 0
	initSource := func(ctx context.Context, issuer string) (oauth2.TokenSource, error) {
		initCount++
		return underlyingSource, nil
	}

	ctx := context.Background()
	c, err := New(ctx, zitadel.New("localhost", zitadel.WithInsecure("8080")),
		WithAuth(initSource),
	)
	require.NoError(t, err)
	defer c.Close()

	assert.Equal(t, 1, initCount)

	tok1, err := c.GetValidToken()
	require.NoError(t, err)
	assert.Equal(t, "cached-token-123", tok1)

	tok2, err := c.GetValidToken()
	require.NoError(t, err)
	assert.Equal(t, "cached-token-123", tok2)

	assert.Equal(t, 1, underlyingSource.calls)
}

// TestNew_Authentication_AppliesTransportOptionsToHTTP verifies that the TLS and header options also apply
// to the OIDC discovery and token requests made by the authentication initializers.
func TestNew_Authentication_AppliesTransportOptionsToHTTP(t *testing.T) {
	keyData := testidp.KeyFileJSON(t)
	keyPath := filepath.Join(t.TempDir(), "key.json")
	require.NoError(t, os.WriteFile(keyPath, keyData, 0o600))
	keyFile, err := ConfigFromKeyFileData(keyData)
	require.NoError(t, err)

	tests := []struct {
		name string
		auth TokenSourceInitializer
	}{
		{name: "AuthenticationJWTProfile", auth: AuthenticationJWTProfile(keyFile)},
		{
			name: "JWTAuthentication",
			auth: JWTAuthentication(&oidcclient.KeyFile{UserID: keyFile.UserID, KeyID: keyFile.KeyID, Key: string(keyFile.Key)}),
		},
		{name: "DefaultServiceUserAuthentication", auth: DefaultServiceUserAuthentication(keyPath)},
		{name: "PasswordAuthentication", auth: PasswordAuthentication("user", "secret")},
	}
	for _, tt := range tests {
		for _, useTLS := range []bool{false, true} {
			t.Run(tt.name+"/tls="+strconv.FormatBool(useTLS), func(t *testing.T) {
				idp := testidp.New(t, useTLS)
				_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
				require.NoError(t, err)

				opts := []zitadel.Option{zitadel.WithTransportHeader("x-foo", "bar")}
				if useTLS {
					portNumber, err := strconv.Atoi(port)
					require.NoError(t, err)
					opts = append(opts, zitadel.WithPort(uint16(portNumber)), zitadel.WithInsecureSkipVerifyTLS())
				} else {
					opts = append(opts, zitadel.WithInsecure(port))
				}

				c, err := New(context.Background(), zitadel.New("127.0.0.1", opts...), WithAuth(tt.auth))
				require.NoError(t, err)
				_, err = c.tokenSource.Token()
				require.NoError(t, err)

				assert.Equal(t, "bar", idp.Header(testidp.DiscoveryPath, "x-foo"))
				assert.Equal(t, "bar", idp.Header(testidp.TokenPath, "x-foo"))
			})
		}
	}
}

// TestNew_KeepsAnInjectedHTTPClient verifies that a client in the context, e.g. one that trusts a
// private CA, keeps being used for the OIDC requests next to the transport options.
func TestNew_KeepsAnInjectedHTTPClient(t *testing.T) {
	keyFile, err := ConfigFromKeyFileData(testidp.KeyFileJSON(t))
	require.NoError(t, err)
	idp := testidp.New(t, true)
	_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
	require.NoError(t, err)
	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, idp.Client())

	c, err := New(ctx,
		zitadel.New("127.0.0.1", zitadel.WithPort(uint16(portNumber)), zitadel.WithTransportHeader("x-foo", "bar")),
		WithAuth(AuthenticationJWTProfile(keyFile)),
	)
	require.NoError(t, err)
	_, err = c.tokenSource.Token()
	require.NoError(t, err)

	assert.Equal(t, "bar", idp.Header(testidp.DiscoveryPath, "x-foo"))
	assert.Equal(t, "bar", idp.Header(testidp.TokenPath, "x-foo"))
}

// TestNew_PasswordAuthentication_UsesAnInjectedHTTPClient verifies that the discovery of the client credentials
// authentication goes through a client in the context, e.g. one that trusts a private CA.
func TestNew_PasswordAuthentication_UsesAnInjectedHTTPClient(t *testing.T) {
	idp := testidp.New(t, true)
	_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
	require.NoError(t, err)
	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, idp.Client())

	c, err := New(ctx,
		zitadel.New("127.0.0.1", zitadel.WithPort(uint16(portNumber))),
		WithAuth(PasswordAuthentication("user", "secret")),
	)
	require.NoError(t, err, "the discovery must trust the certificate of the injected client")
	_, err = c.tokenSource.Token()
	require.NoError(t, err)

	assert.True(t, idp.Requested(testidp.DiscoveryPath))
}

// TestNew_HostHeader verifies that a Host transport header sets the host of the OIDC requests
// and the authority of the gRPC calls.
func TestNew_HostHeader(t *testing.T) {
	keyFile, err := ConfigFromKeyFileData(testidp.KeyFileJSON(t))
	require.NoError(t, err)
	idp := testidp.New(t, false)

	var mu sync.Mutex
	var authority string
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		mu.Lock()
		authority = strings.Join(md.Get(":authority"), ",")
		mu.Unlock()
		return status.Error(codes.Unimplemented, "not implemented")
	}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.GracefulStop)

	// the OIDC requests and the gRPC calls go to different servers, so the gRPC dialer is redirected
	_, idpPort, err := net.SplitHostPort(idp.Listener.Addr().String())
	require.NoError(t, err)

	c, err := New(context.Background(),
		zitadel.New("127.0.0.1", zitadel.WithInsecure(idpPort), zitadel.WithTransportHeader("Host", "external.example")),
		WithAuth(AuthenticationJWTProfile(keyFile)),
		WithGRPCDialOptions(grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", lis.Addr().String())
		})),
	)
	require.NoError(t, err)
	_ = c.connection.Invoke(context.Background(), "/zitadel.test.Service/Method", &emptypb.Empty{}, &emptypb.Empty{})

	assert.Equal(t, "external.example", idp.Host(testidp.DiscoveryPath))
	assert.Equal(t, "external.example", idp.Host(testidp.TokenPath))
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "external.example", authority)
}

// TestNew_HostHeaderWithTLS verifies that a Host header does not conflict with the TLS server name
// of the gRPC connection, and still sets the host of the OIDC requests.
func TestNew_HostHeaderWithTLS(t *testing.T) {
	keyFile, err := ConfigFromKeyFileData(testidp.KeyFileJSON(t))
	require.NoError(t, err)
	idp := testidp.New(t, true)
	_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
	require.NoError(t, err)
	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)

	c, err := New(context.Background(),
		zitadel.New("127.0.0.1", zitadel.WithPort(uint16(portNumber)), zitadel.WithInsecureSkipVerifyTLS(), zitadel.WithTransportHeader("Host", "external.example")),
		WithAuth(AuthenticationJWTProfile(keyFile)),
	)
	require.NoError(t, err, "the authority must not conflict with the TLS server name")
	_, err = c.tokenSource.Token()
	require.NoError(t, err)
	require.NoError(t, c.Close())

	assert.Equal(t, "external.example", idp.Host(testidp.DiscoveryPath))
	assert.Equal(t, "external.example", idp.Host(testidp.TokenPath))
}

// TestNew_HostHeader_PasswordAuthentication verifies the same for the discovery and token request of the
// client credentials grant: ZITADEL is reached on its internal address and announces the external host.
func TestNew_HostHeader_PasswordAuthentication(t *testing.T) {
	idp := testidp.New(t, false)
	_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
	require.NoError(t, err)

	c, err := New(context.Background(),
		zitadel.New("127.0.0.1", zitadel.WithInsecure(port), zitadel.WithTransportHeader("Host", "external.example")),
		WithAuth(PasswordAuthentication("user", "secret")),
	)
	require.NoError(t, err)
	_, err = c.tokenSource.Token()
	require.NoError(t, err)

	assert.Equal(t, "external.example", idp.Host(testidp.DiscoveryPath))
	assert.Equal(t, "external.example", idp.Host(testidp.TokenPath))
}

func TestNew_SkipVerifyWithAnInjectedNonTransport_ReturnsAnError(t *testing.T) {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("must not be used")
	})})

	_, err := New(ctx, zitadel.New("127.0.0.1", zitadel.WithInsecureSkipVerifyTLS()), WithAuth(PAT("pat")))

	assert.ErrorContains(t, err, "cannot skip the TLS verification")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNew_TransportHeaders_WithUserUnaryInterceptor(t *testing.T) {
	var mu sync.Mutex
	var gotTransportHeader string
	var gotUserHeader string
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		mu.Lock()
		gotTransportHeader = strings.Join(md.Get("x-foo"), ",")
		gotUserHeader = strings.Join(md.Get("x-user"), ",")
		mu.Unlock()
		return status.Error(codes.Unimplemented, "not implemented")
	}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.GracefulStop)

	_, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)

	userInterceptor := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-user", "custom")
		return invoker(ctx, method, req, reply, cc, opts...)
	}

	c, err := New(context.Background(),
		zitadel.New("127.0.0.1", zitadel.WithInsecure(port), zitadel.WithTransportHeader("x-foo", "bar")),
		WithGRPCDialOptions(grpc.WithUnaryInterceptor(userInterceptor)),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_ = c.connection.Invoke(context.Background(), "/zitadel.test.Service/Method", &emptypb.Empty{}, &emptypb.Empty{})

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "bar", gotTransportHeader)
	assert.Equal(t, "custom", gotUserHeader)
}

func TestNew_TransportHeaders_StreamRPC(t *testing.T) {
	var mu sync.Mutex
	var gotTransportHeader string
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		mu.Lock()
		gotTransportHeader = strings.Join(md.Get("x-foo"), ",")
		mu.Unlock()
		return status.Error(codes.Unimplemented, "not implemented")
	}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.GracefulStop)

	_, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)

	c, err := New(context.Background(),
		zitadel.New("127.0.0.1", zitadel.WithInsecure(port), zitadel.WithTransportHeader("x-foo", "bar")),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	stream, err := c.connection.NewStream(context.Background(), &grpc.StreamDesc{StreamName: "Stream", ServerStreams: true}, "/zitadel.test.Service/Stream")
	require.NoError(t, err)
	var msg emptypb.Empty
	_ = stream.RecvMsg(&msg)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "bar", gotTransportHeader)
}
