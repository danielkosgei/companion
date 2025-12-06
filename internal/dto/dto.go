// Package dto contains request/response data transfer objects for the Companion API.
package dto

import (
	"time"

	"github.com/thenewkenya/companion/internal/models"
)

// EncryptedCredentials represents anonymous authentication credentials.
type EncryptedCredentials struct {
	AnonymousID    string `json:"anonymous_id"`
	CredentialHash string `json:"credential_hash"`
}

// CreateStoryRequest represents a request to create a new story.
type CreateStoryRequest struct {
	Content    string                 `json:"content"`
	Visibility models.VisibilityLevel `json:"visibility"`
	GroupIDs   []string               `json:"group_ids,omitempty"`
}

// UpdateStoryRequest represents a request to update an existing story.
type UpdateStoryRequest struct {
	Content    *string                 `json:"content,omitempty"`
	Visibility *models.VisibilityLevel `json:"visibility,omitempty"`
	GroupIDs   []string                `json:"group_ids,omitempty"`
}

// CreateCommentRequest represents a request to add a comment to a story.
type CreateCommentRequest struct {
	Content string `json:"content"`
}

// CreateVaultItemRequest represents a request to create a vault item.
type CreateVaultItemRequest struct {
	Type              models.VaultItemType `json:"type"`
	EncryptedContent  []byte               `json:"encrypted_content"`
	EncryptedMetadata []byte               `json:"encrypted_metadata,omitempty"`
}

// FileUpload represents an encrypted file upload request.
type FileUpload struct {
	EncryptedData     []byte `json:"encrypted_data"`
	EncryptedMetadata []byte `json:"encrypted_metadata"`
}


// CreateMessageRequest represents a request to send a peer chat message.
type CreateMessageRequest struct {
	ConversationID   string `json:"conversation_id"`
	EncryptedContent []byte `json:"encrypted_content"`
}

// GroupFilters represents filters for listing support groups.
type GroupFilters struct {
	Search string `json:"search,omitempty"`
}

// CreateJournalRequest represents a request to create a journal entry.
type CreateJournalRequest struct {
	EncryptedContent []byte `json:"encrypted_content"`
}

// CreateMoodRequest represents a request to record a mood entry.
type CreateMoodRequest struct {
	Mood  int    `json:"mood"`
	Notes string `json:"notes,omitempty"`
}

// DateRange represents a time range for queries.
type DateRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Pagination represents pagination parameters for list queries.
type Pagination struct {
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

// TrendFilters represents filters for trend queries.
type TrendFilters struct {
	IncidentType string    `json:"incident_type,omitempty"`
	StartDate    time.Time `json:"start_date,omitempty"`
	EndDate      time.Time `json:"end_date,omitempty"`
}

// GenerateReportRequest represents a request to generate a report.
type GenerateReportRequest struct {
	ItemIDs []string `json:"item_ids"`
}

// ShareReportRequest represents a request to share a report with an advocate.
type ShareReportRequest struct {
	AdvocateID     string `json:"advocate_id"`
	ExpiresInHours int    `json:"expires_in_hours,omitempty"`
}

// ContributePatternDataRequest represents a request to contribute anonymized incident data.
type ContributePatternDataRequest struct {
	IncidentType string          `json:"incident_type"`
	Location     models.Location `json:"location"`
}

// LocationQueryRequest represents a request with location parameters.
type LocationQueryRequest struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Radius    float64 `json:"radius,omitempty"`
}

// BlockUserRequest represents a request to block another user.
type BlockUserRequest struct {
	BlockedUserID string `json:"blocked_user_id"`
}

// JoinGroupRequest represents a request to join a support group.
type JoinGroupRequest struct {
	GroupID string `json:"group_id"`
}

// SendMessageRequest represents a request to send a message in a support group.
type SendMessageRequest struct {
	EncryptedContent []byte `json:"encrypted_content"`
}
// CreateJournalEntryRequest represents a request to create a journal entry.
type CreateJournalEntryRequest struct {
	EncryptedContent []byte `json:"encrypted_content"`
}

// RecordMoodRequest represents a request to record a mood.
type RecordMoodRequest struct {
	Mood  int    `json:"mood"`
	Notes string `json:"notes,omitempty"`
}
// ModerationActionRequest represents a request to approve or reject content.
type ModerationActionRequest struct {
	Reason string `json:"reason,omitempty"`
}

// ScanContentRequest represents a request to scan content for issues.
type ScanContentRequest struct {
	Content string `json:"content"`
}

// ModerationQueueResponse represents the response for the moderation queue.
type ModerationQueueResponse struct {
	Items []models.Story `json:"items"`
	Size  int            `json:"size"`
}

// UserDataExport represents an export of all user data.
type UserDataExport struct {
	User           models.User               `json:"user"`
	Stories        []models.Story            `json:"stories"`
	Comments       []models.Comment          `json:"comments"`
	VaultItems     []models.VaultItem        `json:"vault_items"`
	JournalEntries []models.JournalEntry     `json:"journal_entries"`
	MoodHistory    []models.MoodRecord       `json:"mood_history"`
	Reports        []models.Report           `json:"reports"`
	SupportGroups  []models.SupportGroup     `json:"support_groups"`
	ChatMessages   []models.ChatMessage      `json:"chat_messages"`
}
