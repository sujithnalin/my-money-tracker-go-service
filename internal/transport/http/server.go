package httptransport

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v5"
	app "github.com/sujithnalin/my-money-tracker-go-service/internal/application/auth"
	tokeninfra "github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/token"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/ports"
	"go.opentelemetry.io/otel/trace"
)

type Auth interface {
	Register(context.Context, string, string) (app.Account, error)
	ResendVerification(context.Context, string) error
	VerifyEmail(context.Context, string) error
	Login(context.Context, string, string) (app.Credentials, error)
	Refresh(context.Context, string) (app.Credentials, error)
	RequestPasswordReset(context.Context, string) error
	CompletePasswordReset(context.Context, string, string) error
	TokenStatus(context.Context, string) (bool, int64, error)
	AllowRate(context.Context, string, string, string, int, time.Duration) error
	Ready(context.Context) error
}
type AccessParser interface {
	Parse(string, time.Time) (*tokeninfra.Claims, error)
	JWKS() map[string]any
}

type Server struct {
	auth         Auth
	signer       AccessParser
	echo         *echo.Echo
	serviceToken string
	log          *slog.Logger
	requests     atomic.Uint64
}

func New(auth Auth, signer AccessParser, serviceToken string, allowedOrigins []string, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{auth: auth, signer: signer, serviceToken: serviceToken, log: logger}
	e := echo.New()
	e.Use(s.requestContext, s.cors(allowedOrigins), s.securityHeaders, s.bodyLimit, s.accessLog)
	e.HTTPErrorHandler = s.httpError
	e.POST("/api/v1/auth/register", s.register)
	e.POST("/api/v1/auth/verify-email", s.verify)
	e.POST("/api/v1/auth/resend-verification", s.resend)
	e.POST("/api/v1/auth/login", s.login)
	e.POST("/api/v1/auth/refresh", s.refresh)
	e.POST("/api/v1/auth/password-reset/request", s.resetRequest)
	e.POST("/api/v1/auth/password-reset/complete", s.resetComplete)
	e.POST("/api/v1/internal/token-status", s.internalTokenStatus)
	e.GET("/api/v1/.well-known/jwks.json", s.jwks)
	e.GET("/api/v1/health/live", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	e.GET("/api/v1/health/ready", s.ready)
	e.GET("/api/v1/metrics", s.metrics)
	s.echo = e
	return s
}

func (s *Server) Handler() http.Handler { return s.echo }

func (s *Server) cors(origins []string) echo.MiddlewareFunc {
	allowed := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		allowed[origin] = struct{}{}
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			origin := c.Request().Header.Get("Origin")
			if _, ok := allowed[origin]; ok && origin != "" {
				h := c.Response().Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID")
				h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			}
			if c.Request().Method == http.MethodOptions && origin != "" {
				if _, ok := allowed[origin]; ok {
					return c.NoContent(http.StatusNoContent)
				}
			}
			return next(c)
		}
	}
}

func (s *Server) requestContext(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return c.NoContent(http.StatusInternalServerError)
		}
		rid := hex.EncodeToString(b)
		c.Set("request_id", rid)
		c.Response().Header().Set("X-Request-ID", rid)
		c.SetRequest(c.Request().WithContext(ports.WithRequestID(c.Request().Context(), rid)))
		return next(c)
	}
}
func (s *Server) securityHeaders(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		h := c.Response().Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		return next(c)
	}
}
func (s *Server) bodyLimit(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 1<<20)
		return next(c)
	}
}
func (s *Server) accessLog(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		started := time.Now()
		err := next(c)
		s.requests.Add(1)
		status := http.StatusOK
		if resp, ok := c.Response().(*echo.Response); ok && resp.Status != 0 {
			status = resp.Status
		}
		attrs := []any{"request_id", c.Get("request_id"), "method", c.Request().Method, "path", c.Path(), "status", status, "duration_ms", time.Since(started).Milliseconds()}
		if sc := trace.SpanFromContext(c.Request().Context()).SpanContext(); sc.IsValid() {
			attrs = append(attrs, "trace_id", sc.TraceID().String())
		}
		s.log.Info("http_request", attrs...)
		return err
	}
}
func (s *Server) httpError(c *echo.Context, err error) {
	if resp, ok := c.Response().(*echo.Response); ok && resp.Committed {
		return
	}
	s.debugErrorTrace(c, "http_handler_error_trace", err)
	if he, ok := err.(*echo.HTTPError); ok {
		_ = s.fail(c, he.Code, "INVALID_REQUEST", "invalid request")
		return
	}
	s.log.Error("http_handler_error", "request_id", c.Get("request_id"), "error_type", fmt.Sprintf("%T", err))
	_ = s.fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "request could not be completed")
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type emailRequest struct {
	Email string `json:"email"`
}
type tokenRequest struct {
	Token string `json:"token"`
}
type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}
type resetCompleteRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type tokenStatusRequest struct {
	Subject      string `json:"subject"`
	TokenVersion int64  `json:"token_version"`
}

func (s *Server) register(c *echo.Context) error {
	var in registerRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "register", in.Email, 5, 15*time.Minute); err != nil {
		return s.failRate(c, err)
	}
	out, err := s.auth.Register(c.Request().Context(), in.Email, in.Password)
	if err != nil {
		return s.failure(c, err)
	}
	return c.JSON(http.StatusCreated, out)
}
func (s *Server) verify(c *echo.Context) error {
	var in tokenRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "verify", in.Token, 20, time.Hour); err != nil {
		return s.failRate(c, err)
	}
	if err := s.auth.VerifyEmail(c.Request().Context(), in.Token); err != nil {
		return s.failure(c, err)
	}
	return c.JSON(http.StatusOK, map[string]string{"status": "verified"})
}
func (s *Server) resend(c *echo.Context) error {
	var in emailRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "resend", in.Email, 3, time.Hour); err != nil {
		return s.failRate(c, err)
	}
	if err := s.auth.ResendVerification(c.Request().Context(), in.Email); err != nil {
		return s.failure(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}
func (s *Server) login(c *echo.Context) error {
	var in loginRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "login", in.Email, 10, 5*time.Minute); err != nil {
		return s.failRate(c, err)
	}
	out, err := s.auth.Login(c.Request().Context(), in.Email, in.Password)
	if err != nil {
		return s.failure(c, err)
	}
	return c.JSON(http.StatusOK, out)
}
func (s *Server) refresh(c *echo.Context) error {
	var in refreshRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "refresh", in.RefreshToken, 20, 5*time.Minute); err != nil {
		return s.failRate(c, err)
	}
	out, err := s.auth.Refresh(c.Request().Context(), in.RefreshToken)
	if err != nil {
		return s.failure(c, err)
	}
	return c.JSON(http.StatusOK, out)
}
func (s *Server) resetRequest(c *echo.Context) error {
	var in emailRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "reset", in.Email, 3, time.Hour); err != nil {
		return s.failRate(c, err)
	}
	if err := s.auth.RequestPasswordReset(c.Request().Context(), in.Email); err != nil {
		return s.failure(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}
func (s *Server) resetComplete(c *echo.Context) error {
	var in resetCompleteRequest
	if err := c.Bind(&in); err != nil {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if err := s.rate(c, "reset-complete", in.Token, 10, time.Hour); err != nil {
		return s.failRate(c, err)
	}
	if err := s.auth.CompletePasswordReset(c.Request().Context(), in.Token, in.NewPassword); err != nil {
		return s.failure(c, err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (s *Server) internalTokenStatus(c *echo.Context) error {
	if !s.serviceAuthorized(c) {
		return s.fail(c, http.StatusUnauthorized, "AUTH_REQUIRED", "authentication required")
	}
	var in tokenStatusRequest
	if err := c.Bind(&in); err != nil || !uuidPattern.MatchString(in.Subject) || in.TokenVersion < 0 {
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	active, version, err := s.auth.TokenStatus(c.Request().Context(), in.Subject)
	if err != nil {
		return s.fail(c, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", "service temporarily unavailable")
	}
	return c.JSON(http.StatusOK, map[string]any{"active": active && version == in.TokenVersion, "token_version": version})
}
func (s *Server) serviceAuthorized(c *echo.Context) bool {
	if s.serviceToken == "" {
		return false
	}
	parts := strings.SplitN(c.Request().Header.Get("Authorization"), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	v := strings.TrimSpace(parts[1])
	return len(v) == len(s.serviceToken) && subtle.ConstantTimeCompare([]byte(v), []byte(s.serviceToken)) == 1
}

// RequireAccessToken validates ES256 claims and checks current account/token version on every request.
func (s *Server) RequireAccessToken() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			parts := strings.SplitN(c.Request().Header.Get("Authorization"), " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				return s.fail(c, http.StatusUnauthorized, "AUTH_REQUIRED", "authentication required")
			}
			claims, err := s.signer.Parse(strings.TrimSpace(parts[1]), time.Now().UTC())
			if err != nil {
				return s.fail(c, http.StatusUnauthorized, "TOKEN_INVALID", "invalid access token")
			}
			active, version, err := s.auth.TokenStatus(c.Request().Context(), claims.Subject)
			if err != nil {
				return s.fail(c, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", "service temporarily unavailable")
			}
			if !active || claims.TokenVersion == nil || version != *claims.TokenVersion {
				return s.fail(c, http.StatusUnauthorized, "TOKEN_INVALID", "invalid access token")
			}
			c.Set("authenticated_user_id", claims.Subject)
			return next(c)
		}
	}
}
func (s *Server) jwks(c *echo.Context) error { return c.JSON(http.StatusOK, s.signer.JWKS()) }
func (s *Server) ready(c *echo.Context) error {
	if err := s.auth.Ready(c.Request().Context()); err != nil {
		return s.fail(c, http.StatusServiceUnavailable, "NOT_READY", "service temporarily unavailable")
	}
	return c.NoContent(http.StatusOK)
}
func (s *Server) metrics(c *echo.Context) error {
	if !s.serviceAuthorized(c) {
		return s.fail(c, http.StatusUnauthorized, "AUTH_REQUIRED", "authentication required")
	}
	c.Response().Header().Set("Content-Type", "text/plain; version=0.0.4")
	return c.String(http.StatusOK, fmt.Sprintf("identity_http_requests_total %d\n", s.requests.Load()))
}

func (s *Server) rate(c *echo.Context, scope, account string, limit int, period time.Duration) error {
	remote := c.Request().RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	return s.auth.AllowRate(c.Request().Context(), scope, remote, account, limit, period)
}
func (s *Server) failure(c *echo.Context, err error) error {
	s.debugErrorTrace(c, "request_failure_trace", err)
	switch {
	case errors.Is(err, app.ErrInvalid):
		return s.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	case errors.Is(err, app.ErrCredentials):
		return s.fail(c, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid credentials")
	case errors.Is(err, app.ErrUnverified):
		return s.fail(c, http.StatusForbidden, "EMAIL_NOT_VERIFIED", "verify email before signing in")
	case errors.Is(err, app.ErrUnavailable):
		return s.fail(c, http.StatusForbidden, "ACCOUNT_UNAVAILABLE", "account unavailable")
	case errors.Is(err, app.ErrConflict):
		return s.fail(c, http.StatusConflict, "CONFLICT", "account already registered")
	case errors.Is(err, ports.ErrNotFound):
		return s.fail(c, http.StatusBadRequest, "TOKEN_INVALID", "token is invalid or expired")
	default:
		return s.fail(c, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", "service temporarily unavailable")
	}
}

func (s *Server) debugErrorTrace(c *echo.Context, event string, err error) {
	if !s.log.Enabled(c.Request().Context(), slog.LevelDebug) {
		return
	}
	s.log.Debug(event, "request_id", c.Get("request_id"), "error_type", fmt.Sprintf("%T", err), "stack", string(debug.Stack()))
}

func (s *Server) failRate(c *echo.Context, err error) error {
	if errors.Is(err, app.ErrRateLimited) {
		return s.fail(c, http.StatusTooManyRequests, "RATE_LIMITED", "try again later")
	}
	return s.fail(c, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", "service temporarily unavailable")
}
func (s *Server) fail(c *echo.Context, status int, code, message string) error {
	return c.JSON(status, map[string]string{"code": code, "message": message, "request_id": fmt.Sprint(c.Get("request_id"))})
}
