package middleware

import (
	"context"
	"errors"
	"net/http"

	"github.com/zitadel/zitadel-go/v3/pkg/authorization"
)

type Interceptor[T authorization.Ctx] struct {
	authorizer authorization.AuthorizationChecker[T]
}

func New[T authorization.Ctx](authorizer authorization.AuthorizationChecker[T]) *Interceptor[T] {
	return &Interceptor[T]{
		authorizer: authorizer,
	}
}

func (i *Interceptor[T]) RequireAuthorization(options ...authorization.CheckOption) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, err := i.authorizer.CheckAuthorization(req.Context(), req.Header.Get(authorization.HeaderName), options...)
			if err != nil {
				http.Error(w, err.Error(), statusCode(err))
				return
			}
			req = req.WithContext(authorization.WithAuthContext(req.Context(), ctx))
			next.ServeHTTP(w, req)
		})
	}
}

func (i *Interceptor[T]) CheckAuthorization(options ...authorization.CheckOption) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, err := i.authorizer.CheckAuthorization(req.Context(), req.Header.Get(authorization.HeaderName), options...)
			if err == nil {
				req = req.WithContext(authorization.WithAuthContext(req.Context(), ctx))
			}
			next.ServeHTTP(w, req)
		})
	}
}

func (i *Interceptor[T]) Context(ctx context.Context) T {
	return authorization.Context[T](ctx)
}

// statusCode maps a failed authorization check to the status it is reported with.
// An unavailable ZITADEL is not a verdict on the caller's token, so it must not be
// reported as a rejection the caller could do something about.
func statusCode(err error) int {
	switch {
	case errors.Is(err, &authorization.UnauthorizedErr{}):
		return http.StatusUnauthorized
	case errors.Is(err, &authorization.ServiceUnavailableErr{}):
		return http.StatusServiceUnavailable
	default:
		return http.StatusForbidden
	}
}
