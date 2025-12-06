// Package handlers contains HTTP request handlers for the Companion API.
package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/services"
	apierrors "github.com/thenewkenya/companion/pkg/errors"
)

// AuthHandler handles authentication-related HTTP requests.
type AuthHandler struct {
	authService services.AuthService
}

// NewAuthHandler creates a new AuthHandler.
func NewAuthHandler(authService services.AuthService) *AuthHandler {
	return &AuthHandler{authService: authService}
}

// RegisterRequest represents the request body for registration.
type RegisterRequest struct {
	AnonymousID    string `json:"anonymous_id"`
	CredentialHash string `json:"credential_hash"`
}

// LoginRequest represents the request body for login.
type LoginRequest struct {
	AnonymousID    string `json:"anonymous_id"`
	CredentialHash string `json:"credential_hash"`
}

// RefreshTokenRequest represents the request body for token refresh.
type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// AuthResponse represents the response for successful authentication.
type AuthResponse struct {
	UserID       string `json:"user_id"`
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    string `json:"expires_at"`
}


// Register handles user registration.
// POST /api/v1/auth/register
// Requirements: 1.1 - Creates account using only anonymous identifier and encrypted credentials.
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.AnonymousID == "" || req.CredentialHash == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "anonymous_id, credential_hash",
			"message": "both fields are required",
		})
		return
	}

	credentials := dto.EncryptedCredentials{
		AnonymousID:    req.AnonymousID,
		CredentialHash: req.CredentialHash,
	}

	user, err := h.authService.Register(r.Context(), credentials)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	// Automatically authenticate after registration
	session, err := h.authService.Authenticate(r.Context(), credentials)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	response := AuthResponse{
		UserID:       user.ID,
		Token:        session.Token,
		RefreshToken: session.RefreshToken,
		ExpiresAt:    session.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(response)
}

// Login handles user authentication.
// POST /api/v1/auth/login
// Requirements: 1.2 - Issues secure session token without logging IP addresses.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.AnonymousID == "" || req.CredentialHash == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "anonymous_id, credential_hash",
			"message": "both fields are required",
		})
		return
	}

	credentials := dto.EncryptedCredentials{
		AnonymousID:    req.AnonymousID,
		CredentialHash: req.CredentialHash,
	}

	session, err := h.authService.Authenticate(r.Context(), credentials)
	if err != nil {
		switch err {
		case services.ErrInvalidCredentials:
			apierrors.WriteError(w, apierrors.ErrAuthInvalidCredentials)
		case services.ErrAccountLocked:
			apierrors.WriteError(w, apierrors.ErrAuthAccountLocked)
		default:
			apierrors.WriteError(w, apierrors.ErrInternal)
		}
		return
	}

	response := AuthResponse{
		UserID:       session.UserID,
		Token:        session.Token,
		RefreshToken: session.RefreshToken,
		ExpiresAt:    session.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// Logout handles session invalidation.
// POST /api/v1/auth/logout
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	// Get session ID from context (set by auth middleware)
	sessionID, ok := r.Context().Value(SessionIDKey).(string)
	if !ok || sessionID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	if err := h.authService.Logout(r.Context(), sessionID); err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// DeleteAccount handles account deletion.
// DELETE /api/v1/auth/account
// Requirements: 1.3 - Permanently removes all associated data.
func (h *AuthHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	// Get user ID from context (set by auth middleware)
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	if err := h.authService.DeleteAccount(r.Context(), userID); err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// RefreshToken handles token refresh.
// POST /api/v1/auth/refresh
// Requirements: 1.5 - Handles token refresh.
func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var req RefreshTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.RefreshToken == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "refresh_token",
			"message": "refresh token is required",
		})
		return
	}

	session, err := h.authService.RefreshToken(r.Context(), req.RefreshToken)
	if err != nil {
		switch err {
		case services.ErrInvalidToken:
			apierrors.WriteError(w, apierrors.ErrAuthInvalidCredentials)
		case services.ErrTokenExpired:
			apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		default:
			apierrors.WriteError(w, apierrors.ErrInternal)
		}
		return
	}

	response := AuthResponse{
		UserID:       session.UserID,
		Token:        session.Token,
		RefreshToken: session.RefreshToken,
		ExpiresAt:    session.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// Context keys for user information
type contextKey string

const (
	UserIDKey    contextKey = "userID"
	SessionIDKey contextKey = "sessionID"
)
