// Package errors provides error types and handling for the Companion API.
// Error messages are designed to be trauma-informed: non-blaming, supportive,
// clear about what happened, and helpful about next steps.
package errors

import (
	"encoding/json"
	"net/http"
)

// APIError represents a structured error response for the API.
type APIError struct {
	Code    string                 `json:"code"`
	Message string                 `json:"message"`
	Details map[string]interface{} `json:"details,omitempty"`
}

// Error implements the error interface.
func (e *APIError) Error() string {
	return e.Message
}

// WithDetails returns a copy of the error with additional details.
func (e *APIError) WithDetails(details map[string]interface{}) *APIError {
	newErr := *e
	newErr.Details = details
	return &newErr
}

// WriteJSON writes the error as JSON to the response writer.
func (e *APIError) WriteJSON(w http.ResponseWriter, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(e) // Ignore encoding errors as response is already committed
}

// Error code constants organized by category.
const (
	// Authentication errors (401)
	ErrAuthInvalidCredentials = "AUTH_INVALID_CREDENTIALS"
	ErrAuthTokenExpired       = "AUTH_TOKEN_EXPIRED"
	ErrAuthAccountLocked      = "AUTH_ACCOUNT_LOCKED"

	// Authorization errors (403)
	ErrAuthzNotOwner       = "AUTHZ_NOT_OWNER"
	ErrAuthzNotGroupMember = "AUTHZ_NOT_GROUP_MEMBER"
	ErrAuthzBlocked        = "AUTHZ_BLOCKED"

	// Validation errors (400)
	ErrValInvalidVisibility = "VAL_INVALID_VISIBILITY"
	ErrValContentTooLong    = "VAL_CONTENT_TOO_LONG"
	ErrValInvalidDateRange  = "VAL_INVALID_DATE_RANGE"
	ErrValInvalidLocation   = "VAL_INVALID_LOCATION"

	// Not Found errors (404)
	ErrNotFoundUser      = "NOT_FOUND_USER"
	ErrNotFoundStory     = "NOT_FOUND_STORY"
	ErrNotFoundVaultItem = "NOT_FOUND_VAULT_ITEM"
	ErrNotFoundGroup     = "NOT_FOUND_GROUP"
	ErrNotFoundResource  = "NOT_FOUND_RESOURCE"
	ErrNotFoundReport    = "NOT_FOUND_REPORT"

	// Moderation errors
	ErrModerationPending  = "MODERATION_PENDING"
	ErrModerationRejected = "MODERATION_REJECTED"

	// Rate Limiting errors (429)
	ErrRateLimitExceeded = "RATE_LIMIT_EXCEEDED"

	// Internal errors (500)
	ErrInternal = "INTERNAL_ERROR"
)

// traumaInformedMessages maps error codes to supportive, non-blaming messages.
// These messages are designed to be clear, helpful, and never expose internal details.
var traumaInformedMessages = map[string]string{
	// Authentication
	ErrAuthInvalidCredentials: "We couldn't verify your credentials. Please check and try again when you're ready.",
	ErrAuthTokenExpired:       "Your session has ended for your security. Please sign in again to continue.",
	ErrAuthAccountLocked:      "Your account is temporarily paused for security. Please wait a moment before trying again.",

	// Authorization
	ErrAuthzNotOwner:       "This content belongs to someone else. You can only access your own items.",
	ErrAuthzNotGroupMember: "This space is for group members. You're welcome to join the group first.",
	ErrAuthzBlocked:        "This connection isn't available right now.",

	// Validation
	ErrValInvalidVisibility: "Please choose who can see this: public, anonymous, or your support groups.",
	ErrValContentTooLong:    "Your message is a bit long. Try breaking it into smaller parts.",
	ErrValInvalidDateRange:  "Please check the dates you selected and try again.",
	ErrValInvalidLocation:   "We couldn't understand that location. Please try a different format.",

	// Not Found
	ErrNotFoundUser:      "We couldn't find that account. It may have been removed.",
	ErrNotFoundStory:     "That story isn't available. It may have been removed by its author.",
	ErrNotFoundVaultItem: "That item isn't in your vault. It may have been deleted.",
	ErrNotFoundGroup:     "That group isn't available right now.",
	ErrNotFoundResource:  "That resource isn't available. We're working to keep everything up to date.",
	ErrNotFoundReport:    "That report isn't available. It may have been removed.",

	// Moderation
	ErrModerationPending:  "Your content is being reviewed to help keep everyone safe. This usually takes a short while.",
	ErrModerationRejected: "Your content couldn't be published as written. This helps keep everyone safe.",

	// Rate Limiting
	ErrRateLimitExceeded: "Please take a moment before trying again. We're here when you're ready.",

	// Internal
	ErrInternal: "Something unexpected happened on our end. Please try again, and know this isn't your fault.",
}

// traumaInformedGuidance provides supportive next-step guidance for certain errors.
var traumaInformedGuidance = map[string]string{
	ErrModerationRejected:     "Consider removing specific names or locations. You can edit and resubmit when ready.",
	ErrAuthAccountLocked:      "This is a security measure to protect your account. The wait time increases with each attempt.",
	ErrAuthInvalidCredentials: "If you've forgotten your credentials, you may need to create a new anonymous account.",
	ErrValContentTooLong:      "There's no rush. Take your time to share what feels right.",
}

// New creates a new APIError with a trauma-informed message.
func New(code string) *APIError {
	message, ok := traumaInformedMessages[code]
	if !ok {
		message = "Something went wrong. Please try again."
	}

	err := &APIError{
		Code:    code,
		Message: message,
	}

	// Add guidance if available
	if guidance, ok := traumaInformedGuidance[code]; ok {
		err.Details = map[string]interface{}{
			"guidance":          guidance,
			"support_available": true,
		}
	}

	return err
}

// NewWithMessage creates an APIError with a custom message (use sparingly).
func NewWithMessage(code, message string) *APIError {
	return &APIError{
		Code:    code,
		Message: message,
	}
}

// HTTPStatusCode returns the appropriate HTTP status code for an error code.
func HTTPStatusCode(code string) int {
	switch code {
	case ErrAuthInvalidCredentials, ErrAuthTokenExpired, ErrAuthAccountLocked:
		return http.StatusUnauthorized
	case ErrAuthzNotOwner, ErrAuthzNotGroupMember, ErrAuthzBlocked:
		return http.StatusForbidden
	case ErrValInvalidVisibility, ErrValContentTooLong, ErrValInvalidDateRange, ErrValInvalidLocation:
		return http.StatusBadRequest
	case ErrNotFoundUser, ErrNotFoundStory, ErrNotFoundVaultItem, ErrNotFoundGroup, ErrNotFoundResource, ErrNotFoundReport:
		return http.StatusNotFound
	case ErrModerationPending, ErrModerationRejected:
		return http.StatusForbidden
	case ErrRateLimitExceeded:
		return http.StatusTooManyRequests
	default:
		return http.StatusInternalServerError
	}
}

// WriteError writes an error response with the appropriate status code.
func WriteError(w http.ResponseWriter, code string) {
	err := New(code)
	err.WriteJSON(w, HTTPStatusCode(code))
}

// WriteErrorWithDetails writes an error response with additional details.
func WriteErrorWithDetails(w http.ResponseWriter, code string, details map[string]interface{}) {
	err := New(code)
	if err.Details == nil {
		err.Details = details
	} else {
		for k, v := range details {
			err.Details[k] = v
		}
	}
	err.WriteJSON(w, HTTPStatusCode(code))
}
