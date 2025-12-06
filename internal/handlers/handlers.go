// Package handlers contains HTTP request handlers for the Companion API.
package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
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
	_ = json.NewEncoder(w).Encode(response) // Ignore encoding errors as response is already committed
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
	_ = json.NewEncoder(w).Encode(response) // Ignore encoding errors as response is already committed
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
	_ = json.NewEncoder(w).Encode(response) // Ignore encoding errors as response is already committed
}

// Context keys for user information
type contextKey string

const (
	UserIDKey    contextKey = "userID"
	SessionIDKey contextKey = "sessionID"
)

// StoryHandler handles story-related HTTP requests.
type StoryHandler struct {
	storyService services.StoryService
}

// NewStoryHandler creates a new StoryHandler.
func NewStoryHandler(storyService services.StoryService) *StoryHandler {
	return &StoryHandler{storyService: storyService}
}

// Create handles story creation.
// POST /api/v1/stories
// Requirements: 2.1, 2.2 - Creates story with pending moderation status.
func (h *StoryHandler) Create(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.CreateStoryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.Content == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "content",
			"message": "content is required",
		})
		return
	}

	story, err := h.storyService.Create(r.Context(), userID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(story)
}

// Get handles retrieving a single story.
// GET /api/v1/stories/{id}
// Requirements: 2.6 - Checks visibility restrictions.
func (h *StoryHandler) Get(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	// Extract story ID from URL path (last segment)
	storyID := r.PathValue("id")
	if storyID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "story ID is required",
		})
		return
	}

	story, err := h.storyService.Get(r.Context(), userID, storyID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(story)
}

// List handles listing stories.
// GET /api/v1/stories
// Requirements: 2.3 - Returns only approved public stories.
func (h *StoryHandler) List(w http.ResponseWriter, r *http.Request) {
	// Parse pagination parameters
	page := 1
	pageSize := 20
	// TODO: Parse from query params

	pagination := repositories.Pagination{
		Page:     page,
		PageSize: pageSize,
	}

	stories, err := h.storyService.ListPublic(r.Context(), pagination)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"stories": stories,
		"page":    page,
		"size":    len(stories),
	})
}

// Update handles story updates.
// PUT /api/v1/stories/{id}
// Requirements: 2.4 - Updates reset moderation status.
func (h *StoryHandler) Update(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	storyID := r.PathValue("id")
	if storyID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "story ID is required",
		})
		return
	}

	var req dto.UpdateStoryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	story, err := h.storyService.Update(r.Context(), userID, storyID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(story)
}

// Delete handles story deletion.
// DELETE /api/v1/stories/{id}
// Requirements: 2.5 - Cascading deletion of comments.
func (h *StoryHandler) Delete(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	storyID := r.PathValue("id")
	if storyID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "story ID is required",
		})
		return
	}

	err := h.storyService.Delete(r.Context(), userID, storyID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// AddComment handles adding a comment to a story.
// POST /api/v1/stories/{id}/comments
// Requirements: 5.3 - Comments use anonymous identifiers.
func (h *StoryHandler) AddComment(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	storyID := r.PathValue("id")
	if storyID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "story ID is required",
		})
		return
	}

	var req dto.CreateCommentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.Content == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "content",
			"message": "content is required",
		})
		return
	}

	comment, err := h.storyService.AddComment(r.Context(), userID, storyID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(comment)
}

// VaultHandler handles vault-related HTTP requests.
type VaultHandler struct {
	vaultService services.VaultService
}

// NewVaultHandler creates a new VaultHandler.
func NewVaultHandler(vaultService services.VaultService) *VaultHandler {
	return &VaultHandler{vaultService: vaultService}
}

// CreateItem handles vault item creation.
// POST /api/v1/vault/items
// Requirements: 3.1, 3.2 - Stores encrypted content with timestamp.
func (h *VaultHandler) CreateItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.CreateVaultItemRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if len(req.EncryptedContent) == 0 {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "encrypted_content",
			"message": "encrypted content is required",
		})
		return
	}

	item, err := h.vaultService.CreateItem(r.Context(), userID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(item)
}

// GetItem handles retrieving a single vault item.
// GET /api/v1/vault/items/{id}
// Requirements: 3.3 - Returns encrypted content for client-side decryption.
func (h *VaultHandler) GetItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	itemID := r.PathValue("id")
	if itemID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "item ID is required",
		})
		return
	}

	item, err := h.vaultService.GetItem(r.Context(), userID, itemID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundVaultItem)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(item)
}

// ListItems handles listing vault items.
// GET /api/v1/vault/items
func (h *VaultHandler) ListItems(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	// Parse pagination parameters
	page := 1
	pageSize := 20
	// TODO: Parse from query params

	pagination := repositories.Pagination{
		Page:     page,
		PageSize: pageSize,
	}

	items, err := h.vaultService.ListItems(r.Context(), userID, pagination)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"items": items,
		"page":  page,
		"size":  len(items),
	})
}

// DeleteItem handles vault item deletion.
// DELETE /api/v1/vault/items/{id}
// Requirements: 3.5 - Permanent deletion.
func (h *VaultHandler) DeleteItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	itemID := r.PathValue("id")
	if itemID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "item ID is required",
		})
		return
	}

	err := h.vaultService.DeleteItem(r.Context(), userID, itemID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundVaultItem)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// UploadFile handles encrypted file upload.
// POST /api/v1/vault/upload
// Requirements: 3.2 - Generates timestamp for uploads.
func (h *VaultHandler) UploadFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.FileUpload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if len(req.EncryptedData) == 0 {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "encrypted_data",
			"message": "encrypted data is required",
		})
		return
	}

	item, err := h.vaultService.UploadFile(r.Context(), userID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(item)
}

// Export handles vault export.
// GET /api/v1/vault/export
// Requirements: 3.4 - Complete export with timestamps.
func (h *VaultHandler) Export(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	export, err := h.vaultService.Export(r.Context(), userID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(export)
}

// PatternHandler handles pattern recognition HTTP requests.
type PatternHandler struct {
	patternService services.PatternService
}

// NewPatternHandler creates a new PatternHandler.
func NewPatternHandler(patternService services.PatternService) *PatternHandler {
	return &PatternHandler{patternService: patternService}
}

// GetLocationPatterns handles retrieving pattern data for a location.
// GET /api/v1/patterns/location
// Requirements: 4.1, 4.2, 4.3 - Returns anonymized aggregates with threshold suppression.
func (h *PatternHandler) GetLocationPatterns(w http.ResponseWriter, r *http.Request) {
	var req dto.LocationQueryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidLocation, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	radius := req.Radius
	if radius == 0 {
		radius = 1.0 // Default 1km radius
	}

	location := models.Location{
		Latitude:  req.Latitude,
		Longitude: req.Longitude,
	}

	patterns, err := h.patternService.GetLocationPatterns(r.Context(), location, radius)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(patterns)
}

// GetTrends handles retrieving trend data.
// GET /api/v1/patterns/trends
func (h *PatternHandler) GetTrends(w http.ResponseWriter, r *http.Request) {
	// Parse query params for filters
	filters := dto.TrendFilters{
		IncidentType: r.URL.Query().Get("incident_type"),
	}

	trends, err := h.patternService.GetTrends(r.Context(), filters)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"trends": trends,
	})
}

// ContributeData handles contribution of anonymized incident data.
// POST /api/v1/patterns/contribute
// Requirements: 4.1, 4.4 - Anonymizes and stores pattern data.
func (h *PatternHandler) ContributeData(w http.ResponseWriter, r *http.Request) {
	var req dto.ContributePatternDataRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidLocation, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.IncidentType == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "incident_type",
			"message": "incident type is required",
		})
		return
	}

	err := h.patternService.ContributeData(r.Context(), req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "Data contributed successfully",
	})
}

// SupportHandler handles peer support HTTP requests.
type SupportHandler struct {
	supportService services.SupportService
}

// NewSupportHandler creates a new SupportHandler.
func NewSupportHandler(supportService services.SupportService) *SupportHandler {
	return &SupportHandler{supportService: supportService}
}

// ListGroups handles listing available support groups.
// GET /api/v1/support/groups
// Requirements: 5.1 - Lists available support groups.
func (h *SupportHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	// Parse pagination parameters
	page := 1
	pageSize := 20

	pagination := repositories.Pagination{
		Page:     page,
		PageSize: pageSize,
	}

	groups, err := h.supportService.ListGroups(r.Context(), pagination)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"groups": groups,
		"page":   page,
		"size":   len(groups),
	})
}

// JoinGroup handles joining a support group.
// POST /api/v1/support/groups/{id}/join
// Requirements: 5.1 - Assigns anonymous display name.
func (h *SupportHandler) JoinGroup(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	groupID := r.PathValue("id")
	if groupID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "group ID is required",
		})
		return
	}

	membership, err := h.supportService.JoinGroup(r.Context(), userID, groupID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundGroup)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(membership)
}

// LeaveGroup handles leaving a support group.
// POST /api/v1/support/groups/{id}/leave
// Requirements: 5.4 - Removes membership.
func (h *SupportHandler) LeaveGroup(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	groupID := r.PathValue("id")
	if groupID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "group ID is required",
		})
		return
	}

	err := h.supportService.LeaveGroup(r.Context(), userID, groupID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrAuthzNotGroupMember)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// SendMessage handles sending a message to a group.
// POST /api/v1/support/groups/{id}/messages
// Requirements: 5.2 - Stores encrypted messages.
func (h *SupportHandler) SendMessage(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	groupID := r.PathValue("id")
	if groupID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "group ID is required",
		})
		return
	}

	var req dto.SendMessageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if len(req.EncryptedContent) == 0 {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "encrypted_content",
			"message": "encrypted content is required",
		})
		return
	}

	message, err := h.supportService.SendMessage(r.Context(), userID, groupID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrAuthzNotGroupMember)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(message)
}

// GetMessages handles retrieving messages from a group.
// GET /api/v1/support/groups/{id}/messages
// Requirements: 5.5 - Filters messages from blocked users.
func (h *SupportHandler) GetMessages(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	groupID := r.PathValue("id")
	if groupID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "group ID is required",
		})
		return
	}

	pagination := repositories.Pagination{
		Page:     1,
		PageSize: 50,
	}

	messages, err := h.supportService.GetMessages(r.Context(), userID, groupID, pagination)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrAuthzNotGroupMember)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"messages": messages,
		"size":     len(messages),
	})
}

// BlockUser handles blocking another user.
// POST /api/v1/support/block
// Requirements: 5.5 - Prevents communication from blocked users.
func (h *SupportHandler) BlockUser(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.BlockUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if req.BlockedUserID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "blocked_user_id",
			"message": "blocked user ID is required",
		})
		return
	}

	err := h.supportService.BlockUser(r.Context(), userID, req.BlockedUserID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ResourceHandler handles crisis resource HTTP requests.
type ResourceHandler struct {
	resourceService services.ResourceService
}

// NewResourceHandler creates a new ResourceHandler.
func NewResourceHandler(resourceService services.ResourceService) *ResourceHandler {
	return &ResourceHandler{resourceService: resourceService}
}

// GetResources handles listing available resources.
// GET /api/v1/resources
// Requirements: 6.1 - Returns categorized resources.
func (h *ResourceHandler) GetResources(w http.ResponseWriter, r *http.Request) {
	pagination := repositories.Pagination{
		Page:     1,
		PageSize: 50,
	}

	resources, err := h.resourceService.GetResources(r.Context(), pagination)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"resources": resources,
		"size":      len(resources),
	})
}

// GetEmergencyResources handles retrieving emergency resources.
// GET /api/v1/resources/emergency
// Requirements: 6.2 - Returns emergency hotlines.
func (h *ResourceHandler) GetEmergencyResources(w http.ResponseWriter, r *http.Request) {
	resources, err := h.resourceService.GetEmergencyResources(r.Context())
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"resources": resources,
		"size":      len(resources),
	})
}

// GetByLocation handles retrieving resources near a location.
// POST /api/v1/resources/location
// Requirements: 6.2 - Returns resources sorted by proximity.
func (h *ResourceHandler) GetByLocation(w http.ResponseWriter, r *http.Request) {
	var req dto.LocationQueryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidLocation, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	radius := req.Radius
	if radius == 0 {
		radius = 50.0 // Default 50km radius
	}

	location := models.Location{
		Latitude:  req.Latitude,
		Longitude: req.Longitude,
	}

	resources, err := h.resourceService.GetByLocation(r.Context(), location, radius)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"resources": resources,
		"size":      len(resources),
	})
}

// GetByCategory handles retrieving resources in a category.
// GET /api/v1/resources/category/{category}
// Requirements: 6.1 - Returns resources by category.
func (h *ResourceHandler) GetByCategory(w http.ResponseWriter, r *http.Request) {
	category := r.PathValue("category")
	if category == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "category",
			"message": "category is required",
		})
		return
	}

	resources, err := h.resourceService.GetByCategory(r.Context(), category)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"resources": resources,
		"category":  category,
		"size":      len(resources),
	})
}

// ReportHandler handles reporting HTTP requests.
type ReportHandler struct {
	reportService services.ReportService
}

// NewReportHandler creates a new ReportHandler.
func NewReportHandler(reportService services.ReportService) *ReportHandler {
	return &ReportHandler{reportService: reportService}
}

// Generate handles report generation.
// POST /api/v1/reports/generate
// Requirements: 7.1 - Creates report from selected vault items.
func (h *ReportHandler) Generate(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.GenerateReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	if len(req.ItemIDs) == 0 {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "item_ids",
			"message": "at least one item ID is required",
		})
		return
	}

	report, err := h.reportService.Generate(r.Context(), userID, req.ItemIDs)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(report)
}

// GetAdvocates handles listing verified advocates.
// GET /api/v1/reports/advocates
// Requirements: 7.2 - Returns only verified advocates.
func (h *ReportHandler) GetAdvocates(w http.ResponseWriter, r *http.Request) {
	advocates, err := h.reportService.GetAdvocates(r.Context())
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"advocates": advocates,
		"size":      len(advocates),
	})
}

// ShareReport handles creating a share link for a report.
// POST /api/v1/reports/{id}/share
// Requirements: 7.4 - Creates time-limited share link.
func (h *ReportHandler) ShareReport(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	reportID := r.PathValue("id")
	if reportID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "report ID is required",
		})
		return
	}

	var req dto.ShareReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	// Default to 7-day expiration
	expiresIn := 7 * 24 * time.Hour
	if req.ExpiresInHours > 0 {
		expiresIn = time.Duration(req.ExpiresInHours) * time.Hour
	}

	link, err := h.reportService.ShareReport(r.Context(), userID, reportID, req.AdvocateID, expiresIn)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundReport)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(link)
}

// RevokeAccess handles revoking all share links for a report.
// POST /api/v1/reports/{id}/revoke
// Requirements: 7.5 - Revokes all share links.
func (h *ReportHandler) RevokeAccess(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	reportID := r.PathValue("id")
	if reportID == "" {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field":   "id",
			"message": "report ID is required",
		})
		return
	}

	err := h.reportService.RevokeAccess(r.Context(), userID, reportID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrNotFoundReport)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// WellnessHandler handles wellness HTTP requests.
type WellnessHandler struct {
	wellnessService services.WellnessService
}

// NewWellnessHandler creates a new WellnessHandler.
func NewWellnessHandler(wellnessService services.WellnessService) *WellnessHandler {
	return &WellnessHandler{wellnessService: wellnessService}
}

// GetGroundingExercises handles retrieving grounding exercises.
// GET /api/v1/wellness/exercises
// Requirements: 8.1 - Lists grounding exercises.
func (h *WellnessHandler) GetGroundingExercises(w http.ResponseWriter, r *http.Request) {
	exercises, err := h.wellnessService.GetGroundingExercises(r.Context())
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"exercises": exercises,
		"size":      len(exercises),
	})
}

// CreateJournalEntry handles creating a journal entry.
// POST /api/v1/wellness/journal
// Requirements: 8.2 - Creates encrypted journal entry.
func (h *WellnessHandler) CreateJournalEntry(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.CreateJournalEntryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	entry, err := h.wellnessService.CreateJournalEntry(r.Context(), userID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(entry)
}

// GetJournalEntries handles retrieving journal entries.
// GET /api/v1/wellness/journal
// Requirements: 8.2 - Lists user's journal entries.
func (h *WellnessHandler) GetJournalEntries(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	entries, err := h.wellnessService.GetJournalEntries(r.Context(), userID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"entries": entries,
		"size":    len(entries),
	})
}

// RecordMood handles recording a mood.
// POST /api/v1/wellness/mood
// Requirements: 8.3 - Records mood.
func (h *WellnessHandler) RecordMood(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	var req dto.RecordMoodRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	record, err := h.wellnessService.RecordMood(r.Context(), userID, req)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(record)
}

// GetMoodHistory handles retrieving mood history.
// GET /api/v1/wellness/mood
// Requirements: 8.4 - Lists mood history.
func (h *WellnessHandler) GetMoodHistory(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(UserIDKey).(string)
	if !ok || userID == "" {
		apierrors.WriteError(w, apierrors.ErrAuthTokenExpired)
		return
	}

	records, err := h.wellnessService.GetMoodHistory(r.Context(), userID)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"history": records,
		"size":    len(records),
	})
}

// ActivatePanicMode handles panic mode activation.
// POST /api/v1/wellness/panic
// Requirements: 8.5 - Activates panic response.
func (h *WellnessHandler) ActivatePanicMode(w http.ResponseWriter, r *http.Request) {
	// Parse optional location from body if needed, but for now simple activation
	// We can treat body as optional LocationQueryRequest or empty

	var location *models.Location
	// Attempt to decode location if present, ignore error if empty
	var req dto.LocationQueryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
		location = &models.Location{
			Latitude:  req.Latitude,
			Longitude: req.Longitude,
		}
	}

	response, err := h.wellnessService.ActivatePanicMode(r.Context(), location)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response) // Ignore encoding errors as response is already committed
}

// ModerationHandler handles content moderation HTTP requests.
type ModerationHandler struct {
	moderationService services.ModerationService
}

// NewModerationHandler creates a new ModerationHandler.
func NewModerationHandler(moderationService services.ModerationService) *ModerationHandler {
	return &ModerationHandler{moderationService: moderationService}
}

// ScanContent handles scanning content for threats.
// POST /api/v1/moderation/scan
// Requirements: 9.1 - Automated scanning.
func (h *ModerationHandler) ScanContent(w http.ResponseWriter, r *http.Request) {
	var req dto.ScanContentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierrors.WriteErrorWithDetails(w, apierrors.ErrValInvalidVisibility, map[string]interface{}{
			"field": "body",
			"error": "invalid request body",
		})
		return
	}

	status, err := h.moderationService.ScanContent(r.Context(), req.Content)
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": status,
	})
}

// GetQueue handles retrieving the moderation queue.
// GET /api/v1/moderation/queue
func (h *ModerationHandler) GetQueue(w http.ResponseWriter, r *http.Request) {
	// Simple pagination parsing, default to page 1 size 20
	page := 1
	pageSize := 20
	// TODO: Parse query params for page/pageSize if needed

	queue, err := h.moderationService.GetQueue(r.Context(), repositories.Pagination{Page: page, PageSize: pageSize})
	if err != nil {
		apierrors.WriteError(w, apierrors.ErrInternal)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"items": queue,
		"size":  len(queue),
	})
}

// Approve handles approving content.
// POST /api/v1/moderation/{type}/{id}/approve
// Requirements: 9.3 - Approval makes content visible.
func (h *ModerationHandler) Approve(w http.ResponseWriter, r *http.Request) {
	itemID := r.PathValue("id")
	if itemID == "" {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory) // Or invalid ID err
		return
	}

	if err := h.moderationService.Approve(r.Context(), itemID); err != nil {
		if err == repositories.ErrStoryNotFound {
			apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		} else {
			apierrors.WriteError(w, apierrors.ErrInternal)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Reject handles rejecting content.
// POST /api/v1/moderation/{type}/{id}/reject
// Requirements: 9.4 - Rejection updates status.
func (h *ModerationHandler) Reject(w http.ResponseWriter, r *http.Request) {
	itemID := r.PathValue("id")
	if itemID == "" {
		apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		return
	}

	var req dto.ModerationActionRequest
	_ = json.NewDecoder(r.Body).Decode(&req) // Reason optional, body might be empty or valid

	if err := h.moderationService.Reject(r.Context(), itemID, req.Reason); err != nil {
		if err == repositories.ErrStoryNotFound {
			apierrors.WriteError(w, apierrors.ErrNotFoundStory)
		} else {
			apierrors.WriteError(w, apierrors.ErrInternal)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
