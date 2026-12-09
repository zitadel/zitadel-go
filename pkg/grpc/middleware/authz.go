package middleware

import (
	"context"
	"errors"

	"github.com/grpc-ecosystem/go-grpc-middleware/v2/metadata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zitadel/zitadel-go/v3/pkg/authorization"
)

type Interceptor[T authorization.Ctx] struct {
	authorizer authorization.AuthorizationChecker[T]
	checks     map[string][]authorization.CheckOption
}

func New[T authorization.Ctx](authorizer authorization.AuthorizationChecker[T], checks map[string][]authorization.CheckOption) *Interceptor[T] {
	return &Interceptor[T]{
		authorizer: authorizer,
		checks:     checks,
	}
}

// Unary creates a [grpc.UnaryServerInterceptor].
// Ensure to configure the [Interceptor] with the required checks.
// If no checks are provided the interceptor will allow public access to the API.
func (i *Interceptor[T]) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		ctx, err = i.intercept(ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// Stream creates a [grpc.StreamServerInterceptor].
// Ensure to configure the [Interceptor] with the required checks.
// If no checks are provided the interceptor will allow public access to the API.
func (i *Interceptor[T]) Stream() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := i.intercept(stream.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &serverStream{ServerStream: stream, ctx: ctx})
	}
}

// Context wraps the [authorization.Context] function to directly return the typed [authorization.Ctx] of the [Interceptor].
func (i *Interceptor[T]) Context(ctx context.Context) T {
	return authorization.Context[T](ctx)
}

func (i *Interceptor[T]) intercept(ctx context.Context, method string) (context.Context, error) {
	for endpoint, checks := range i.checks {
		if endpoint != method {
			continue
		}
		authCtx, err := i.authorizer.CheckAuthorization(ctx, metadata.ExtractIncoming(ctx).Get(authorization.HeaderName), checks...)
		if err != nil {
			return nil, status.Error(statusCode(err), err.Error())
		}
		return authorization.WithAuthContext(ctx, authCtx), nil
	}
	return ctx, nil
}

// serverStream is required to be able to intercept and annotate the [context.Context]
// between the client call and the server.
type serverStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *serverStream) Context() context.Context {
	return s.ctx
}

// statusCode maps a failed authorization check to the code it is reported with.
// An unavailable ZITADEL is not a verdict on the caller's token, so it is reported as
// Unavailable, which callers may retry, and not as PermissionDenied, which they may not.
func statusCode(err error) codes.Code {
	switch {
	case errors.Is(err, &authorization.UnauthorizedErr{}):
		return codes.Unauthenticated
	case errors.Is(err, &authorization.ServiceUnavailableErr{}):
		return codes.Unavailable
	default:
		return codes.PermissionDenied
	}
}
