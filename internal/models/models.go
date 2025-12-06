// Package models contains data structures for the Companion API.
package models

import "time"

// VisibilityLevel represents the audience scope for a story.
type VisibilityLevel string

const (
	VisibilityPublic           VisibilityLevel = "public"
	VisibilityAnonymous        VisibilityLevel = "anonymous"
	VisibilitySupportGroupOnly VisibilityLevel = "support_group_only"
)

// ModerationStatus represents the moderation state of content.
type ModerationStatus string

const (
	StatusPending  ModerationStatus = "pending"
	StatusApproved ModerationStatus = "approved"
	StatusRejected ModerationStatus = "rejected"
	StatusPriority ModerationStatus = "priority"
)

// VaultItemType represents the type of item stored in the evidence vault.
type VaultItemType string

const (
	VaultItemText  VaultItemType = "text"
	VaultItemFile  VaultItemType = "file"
	VaultItemImage VaultItemType = "image"
	VaultItemNote  VaultItemType = "note"
)

// User represents an anonymous user account.
type User struct {
	ID                string     `json:"id"`
	AnonymousID       string     `json:"anonymous_id"`
	CredentialHash    []byte     `json:"-"`
	Salt              []byte     `json:"-"`
	EncryptionKeySalt []byte     `json:"-"`
	CreatedAt         time.Time  `json:"created_at"`
	LastLoginAt       time.Time  `json:"last_login_at"`
	FailedAttempts    int        `json:"-"`
	LockedUntil       *time.Time `json:"-"`
}

// Session represents an authenticated user session.
type Session struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	Token        string    `json:"token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// Story represents a written account of an experience.
type Story struct {
	ID              string           `json:"id"`
	AuthorID        string           `json:"author_id"`
	AnonymousAuthor string           `json:"anonymous_author"`
	Content         string           `json:"content"`
	Visibility      VisibilityLevel  `json:"visibility"`
	Status          ModerationStatus `json:"status"`
	GroupIDs        []string         `json:"group_ids,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

// Comment represents a comment on a story.
type Comment struct {
	ID          string    `json:"id"`
	StoryID     string    `json:"story_id"`
	AuthorID    string    `json:"author_id"`
	AnonymousID string    `json:"anonymous_id"`
	Content     string    `json:"content"`
	CreatedAt   time.Time `json:"created_at"`
}

// VaultItem represents an individual piece of evidence in the vault.
type VaultItem struct {
	ID                string        `json:"id"`
	UserID            string        `json:"user_id"`
	Type              VaultItemType `json:"type"`
	EncryptedContent  []byte        `json:"encrypted_content"`
	EncryptedMetadata []byte        `json:"encrypted_metadata"`
	Timestamp         time.Time     `json:"timestamp"`
	CreatedAt         time.Time     `json:"created_at"`
}

// VaultExport represents an encrypted archive of all vault items.
type VaultExport struct {
	UserID     string      `json:"user_id"`
	Items      []VaultItem `json:"items"`
	ExportedAt time.Time   `json:"exported_at"`
	Checksum   string      `json:"checksum"`
}

// Location represents a geographic coordinate.
type Location struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

// AnonymizedIncident represents anonymized incident data for pattern recognition.
type AnonymizedIncident struct {
	ID           string    `json:"id"`
	LocationHash string    `json:"location_hash"`
	IncidentType string    `json:"incident_type"`
	Timestamp    time.Time `json:"timestamp"`
	GridCell     string    `json:"grid_cell"`
}

// Trend represents a pattern trend indicator.
type Trend struct {
	Type        string  `json:"type"`
	Description string  `json:"description"`
	Change      float64 `json:"change"`
	Period      string  `json:"period"`
}

// PatternData represents aggregated pattern data for a location.
type PatternData struct {
	Location       Location       `json:"location"`
	Radius         float64        `json:"radius"`
	TotalIncidents int            `json:"total_incidents"`
	ByType         map[string]int `json:"by_type"`
	Trends         []Trend        `json:"trends"`
	MinThreshold   int            `json:"min_threshold"`
	IsSuppressed   bool           `json:"is_suppressed"`
}


// SupportGroup represents a collection of survivors who can communicate privately.
type SupportGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	MemberCount int       `json:"member_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// GroupMembership represents a user's membership in a support group.
type GroupMembership struct {
	GroupID     string    `json:"group_id"`
	UserID      string    `json:"user_id"`
	DisplayName string    `json:"display_name"`
	JoinedAt    time.Time `json:"joined_at"`
}

// Message represents an encrypted peer chat message.
type Message struct {
	ID               string           `json:"id"`
	ConversationID   string           `json:"conversation_id"`
	SenderID         string           `json:"sender_id"`
	EncryptedContent []byte           `json:"encrypted_content"`
	Status           ModerationStatus `json:"status"`
	CreatedAt        time.Time        `json:"created_at"`
}

// Resource represents a crisis resource (hotline, legal guidance, medical info).
type Resource struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
	ContactInfo string    `json:"contact_info"`
	Location    *Location `json:"location,omitempty"`
	IsEmergency bool      `json:"is_emergency"`
	NextSteps   string    `json:"next_steps"`
	Active      bool      `json:"active"`
}

// Advocate represents a verified NGO or legal advocate.
type Advocate struct {
	ID           string   `json:"id"`
	Organization string   `json:"organization"`
	Type         string   `json:"type"`
	Location     Location `json:"location"`
	ContactInfo  string   `json:"contact_info"`
	Verified     bool     `json:"verified"`
}

// Report represents a formatted document generated from vault items.
type Report struct {
	ID          string      `json:"id"`
	UserID      string      `json:"user_id"`
	Items       []VaultItem `json:"items"`
	GeneratedAt time.Time   `json:"generated_at"`
	Checksum    string      `json:"checksum"`
}

// ShareLink represents a secure, time-limited access link for a report.
type ShareLink struct {
	ID         string    `json:"id"`
	ReportID   string    `json:"report_id"`
	AdvocateID string    `json:"advocate_id"`
	Token      string    `json:"token"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
}

// GroundingExercise represents a trauma-informed wellness tool.
type GroundingExercise struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Duration    int      `json:"duration_seconds"`
	Steps       []string `json:"steps"`
}

// JournalEntry represents a private encrypted reflection.
type JournalEntry struct {
	ID               string    `json:"id"`
	UserID           string    `json:"user_id"`
	EncryptedContent []byte    `json:"encrypted_content"`
	CreatedAt        time.Time `json:"created_at"`
}

// MoodRecord represents a tracked emotional state entry.
type MoodRecord struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Mood      int       `json:"mood"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// PanicResponse represents the response for panic mode activation.
type PanicResponse struct {
	CrisisResources    []Resource          `json:"crisis_resources"`
	GroundingExercises []GroundingExercise `json:"grounding_exercises"`
}

// ChatMessage represents an encrypted message in a support group chat.
type ChatMessage struct {
	ID                string    `json:"id"`
	GroupID           string    `json:"group_id"`
	SenderID          string    `json:"sender_id"`
	SenderDisplayName string    `json:"sender_display_name"`
	EncryptedContent  []byte    `json:"encrypted_content"`
	CreatedAt         time.Time `json:"created_at"`
}

// UserBlock represents a block between two users.
type UserBlock struct {
	BlockerID string    `json:"blocker_id"`
	BlockedID string    `json:"blocked_id"`
	CreatedAt time.Time `json:"created_at"`
}
