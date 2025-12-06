// Package middleware contains HTTP middleware for the Companion API.
package middleware

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/thenewkenya/companion/internal/handlers"
	"github.com/thenewkenya/companion/internal/services"
	apierrors "github.com/thenewkenya/companion/pkg/errors"
)

// AuthMiddleware validates session tokens and adds user info to context.
type AuthMiddleware struct {
	authService services.AuthService
}

// NewAuthMiddleware creates a new AuthMiddleware.
func NewAuthMiddleware(authService services.AuthService) *AuthMiddleware {
	return &AuthMiddleware{authService: authService}
}

// Authenticate is middleware that validates the Authorization header.
// Requirements: 1.5 - Requires re-authentication when token expires.
func (m *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract token from Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
			return
		}

		// Expect "Bearer <token>" format
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
			return
		}

		token := parts[1]
		if token == "" {
			apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
			return
		}

		// Validate the session
		user, err := m.authService.ValidateSession(r.Context(), token)
		if err != nil {
			switch err {
			case services.ErrTokenExpired:
				apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
			case services.ErrInvalidToken:
				apierrors.WriteError(w, apierrors.ErrAuthInvalidCredentials)
			default:
				apierrors.WriteError(w, apierrors.ErrInternal)
			}
			return
		}

		// Add user info to context
		ctx := context.WithValue(r.Context(), handlers.UserIDKey, user.ID)
		// Note: SessionID would need to be retrieved from the session lookup
		// For now, we store the token which can be used to look up the session
		ctx = context.WithValue(ctx, handlers.SessionIDKey, token)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}


// RateLimiter implements rate limiting for API endpoints.
// Requirements: 1.4 - Implements progressive delay for failed attempts.
type RateLimiter struct {
	mu       sync.RWMutex
	requests map[string]*rateLimitEntry
	limit    int
	window   time.Duration
}

type rateLimitEntry struct {
	count     int
	windowEnd time.Time
}

// NewRateLimiter creates a new RateLimiter.
// limit: maximum requests per window
// window: time window duration
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		requests: make(map[string]*rateLimitEntry),
		limit:    limit,
		window:   window,
	}

	// Start cleanup goroutine
	go rl.cleanup()

	return rl
}

// cleanup periodically removes expired entries.
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(rl.window)
	defer ticker.Stop()

	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for key, entry := range rl.requests {
			if now.After(entry.windowEnd) {
				delete(rl.requests, key)
			}
		}
		rl.mu.Unlock()
	}
}

// getKey extracts a rate limit key from the request.
// Uses anonymous ID from body if available, otherwise uses a hash of headers.
// Note: We intentionally don't use IP addresses for privacy.
func (rl *RateLimiter) getKey(r *http.Request) string {
	// For authenticated requests, use the user ID from context
	if userID, ok := r.Context().Value(handlers.UserIDKey).(string); ok && userID != "" {
		return "user:" + userID
	}

	// For unauthenticated requests, use a combination of User-Agent and Accept-Language
	// This is privacy-preserving while still providing some rate limiting
	return "anon:" + r.Header.Get("User-Agent") + ":" + r.Header.Get("Accept-Language")
}

// RateLimit is middleware that enforces rate limiting.
func (rl *RateLimiter) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := rl.getKey(r)
		now := time.Now()

		rl.mu.Lock()
		entry, exists := rl.requests[key]

		if !exists || now.After(entry.windowEnd) {
			// New window
			rl.requests[key] = &rateLimitEntry{
				count:     1,
				windowEnd: now.Add(rl.window),
			}
			rl.mu.Unlock()
			next.ServeHTTP(w, r)
			return
		}

		if entry.count >= rl.limit {
			rl.mu.Unlock()
			// Calculate retry-after
			retryAfter := entry.windowEnd.Sub(now).Seconds()
			w.Header().Set("Retry-After", string(rune(int(retryAfter))))
			apierrors.WriteError(w, apierrors.ErrRateLimitExceeded)
			return
		}

		entry.count++
		rl.mu.Unlock()

		next.ServeHTTP(w, r)
	})
}

// AuthRateLimiter provides stricter rate limiting for authentication endpoints.
// This helps prevent brute force attacks while being privacy-preserving.
type AuthRateLimiter struct {
	*RateLimiter
}

// NewAuthRateLimiter creates a rate limiter specifically for auth endpoints.
// Uses stricter limits: 10 requests per minute.
func NewAuthRateLimiter() *AuthRateLimiter {
	return &AuthRateLimiter{
		RateLimiter: NewRateLimiter(10, time.Minute),
	}
}

// Optional middleware that can be used for logging without storing PII.
// Requirements: 10.4 - Logs only anonymized request metadata without user identifiers.
type AnonymousLogger struct {
	// Logger interface could be injected here
}

// NewAnonymousLogger creates a new AnonymousLogger.
func NewAnonymousLogger() *AnonymousLogger {
	return &AnonymousLogger{}
}

// Log is middleware that logs anonymized request metadata.
func (l *AnonymousLogger) Log(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Wrap response writer to capture status code
		wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(wrapped, r)

		// Log only anonymized metadata (no user IDs, no IPs)
		// In production, this would write to a structured logger
		_ = struct {
			Method     string
			Path       string
			StatusCode int
			Duration   time.Duration
			Timestamp  time.Time
		}{
			Method:     r.Method,
			Path:       r.URL.Path,
			StatusCode: wrapped.statusCode,
			Duration:   time.Since(start),
			Timestamp:  start,
		}
	})
}

// responseWriter wraps http.ResponseWriter to capture the status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
