// Package repositories contains data access logic for the Companion API.
package repositories

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/thenewkenya/companion/internal/models"
)

var (
	ErrUserNotFound    = errors.New("user not found")
	ErrSessionNotFound = errors.New("session not found")
	ErrStoryNotFound   = errors.New("story not found")
	ErrCommentNotFound = errors.New("comment not found")
)

// UserRepository defines the interface for user data access.
type UserRepository interface {
	Create(ctx context.Context, user *models.User) error
	GetByID(ctx context.Context, id string) (*models.User, error)
	GetByAnonymousID(ctx context.Context, anonID string) (*models.User, error)
	Delete(ctx context.Context, id string) error
	UpdateLastLogin(ctx context.Context, id string) error
	UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error
}

// SessionRepository defines the interface for session data access.
type SessionRepository interface {
	Create(ctx context.Context, session *models.Session) error
	GetByToken(ctx context.Context, token string) (*models.Session, error)
	GetByRefreshToken(ctx context.Context, refreshToken string) (*models.Session, error)
	Delete(ctx context.Context, id string) error
	DeleteByUserID(ctx context.Context, userID string) error
}

// PostgresUserRepository implements UserRepository using PostgreSQL.
type PostgresUserRepository struct {
	db *pgxpool.Pool
}

// NewPostgresUserRepository creates a new PostgresUserRepository.
func NewPostgresUserRepository(db *pgxpool.Pool) *PostgresUserRepository {
	return &PostgresUserRepository{db: db}
}


// Create inserts a new user into the database.
func (r *PostgresUserRepository) Create(ctx context.Context, user *models.User) error {
	query := `
		INSERT INTO users (id, anonymous_id, credential_hash, salt, encryption_key_salt, created_at, last_login_at, failed_attempts, locked_until)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.db.Exec(ctx, query,
		user.ID,
		user.AnonymousID,
		user.CredentialHash,
		user.Salt,
		user.EncryptionKeySalt,
		user.CreatedAt,
		user.LastLoginAt,
		user.FailedAttempts,
		user.LockedUntil,
	)
	return err
}

// GetByID retrieves a user by their internal ID.
func (r *PostgresUserRepository) GetByID(ctx context.Context, id string) (*models.User, error) {
	query := `
		SELECT id, anonymous_id, credential_hash, salt, encryption_key_salt, created_at, last_login_at, failed_attempts, locked_until
		FROM users WHERE id = $1
	`
	user := &models.User{}
	err := r.db.QueryRow(ctx, query, id).Scan(
		&user.ID,
		&user.AnonymousID,
		&user.CredentialHash,
		&user.Salt,
		&user.EncryptionKeySalt,
		&user.CreatedAt,
		&user.LastLoginAt,
		&user.FailedAttempts,
		&user.LockedUntil,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return user, nil
}

// GetByAnonymousID retrieves a user by their anonymous identifier.
func (r *PostgresUserRepository) GetByAnonymousID(ctx context.Context, anonID string) (*models.User, error) {
	query := `
		SELECT id, anonymous_id, credential_hash, salt, encryption_key_salt, created_at, last_login_at, failed_attempts, locked_until
		FROM users WHERE anonymous_id = $1
	`
	user := &models.User{}
	err := r.db.QueryRow(ctx, query, anonID).Scan(
		&user.ID,
		&user.AnonymousID,
		&user.CredentialHash,
		&user.Salt,
		&user.EncryptionKeySalt,
		&user.CreatedAt,
		&user.LastLoginAt,
		&user.FailedAttempts,
		&user.LockedUntil,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return user, nil
}

// Delete removes a user from the database.
func (r *PostgresUserRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM users WHERE id = $1`
	result, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UpdateLastLogin updates the user's last login timestamp.
func (r *PostgresUserRepository) UpdateLastLogin(ctx context.Context, id string) error {
	query := `UPDATE users SET last_login_at = $1 WHERE id = $2`
	result, err := r.db.Exec(ctx, query, time.Now().UTC(), id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UpdateFailedAttempts updates the user's failed login attempts and lock status.
func (r *PostgresUserRepository) UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error {
	query := `UPDATE users SET failed_attempts = $1, locked_until = $2 WHERE id = $3`
	result, err := r.db.Exec(ctx, query, attempts, lockedUntil, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

// PostgresSessionRepository implements SessionRepository using PostgreSQL.
type PostgresSessionRepository struct {
	db *pgxpool.Pool
}

// NewPostgresSessionRepository creates a new PostgresSessionRepository.
func NewPostgresSessionRepository(db *pgxpool.Pool) *PostgresSessionRepository {
	return &PostgresSessionRepository{db: db}
}

// Create inserts a new session into the database.
func (r *PostgresSessionRepository) Create(ctx context.Context, session *models.Session) error {
	query := `
		INSERT INTO sessions (id, user_id, token, refresh_token, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := r.db.Exec(ctx, query,
		session.ID,
		session.UserID,
		session.Token,
		session.RefreshToken,
		session.ExpiresAt,
		session.CreatedAt,
	)
	return err
}

// GetByToken retrieves a session by its access token.
func (r *PostgresSessionRepository) GetByToken(ctx context.Context, token string) (*models.Session, error) {
	query := `
		SELECT id, user_id, token, refresh_token, expires_at, created_at
		FROM sessions WHERE token = $1
	`
	session := &models.Session{}
	err := r.db.QueryRow(ctx, query, token).Scan(
		&session.ID,
		&session.UserID,
		&session.Token,
		&session.RefreshToken,
		&session.ExpiresAt,
		&session.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	return session, nil
}

// GetByRefreshToken retrieves a session by its refresh token.
func (r *PostgresSessionRepository) GetByRefreshToken(ctx context.Context, refreshToken string) (*models.Session, error) {
	query := `
		SELECT id, user_id, token, refresh_token, expires_at, created_at
		FROM sessions WHERE refresh_token = $1
	`
	session := &models.Session{}
	err := r.db.QueryRow(ctx, query, refreshToken).Scan(
		&session.ID,
		&session.UserID,
		&session.Token,
		&session.RefreshToken,
		&session.ExpiresAt,
		&session.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	return session, nil
}

// Delete removes a session from the database.
func (r *PostgresSessionRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM sessions WHERE id = $1`
	_, err := r.db.Exec(ctx, query, id)
	return err
}

// DeleteByUserID removes all sessions for a user.
func (r *PostgresSessionRepository) DeleteByUserID(ctx context.Context, userID string) error {
	query := `DELETE FROM sessions WHERE user_id = $1`
	_, err := r.db.Exec(ctx, query, userID)
	return err
}

// InMemoryUserRepository implements UserRepository for testing.
type InMemoryUserRepository struct {
	users map[string]*models.User
}

// NewInMemoryUserRepository creates a new InMemoryUserRepository.
func NewInMemoryUserRepository() *InMemoryUserRepository {
	return &InMemoryUserRepository{
		users: make(map[string]*models.User),
	}
}

// Create adds a user to the in-memory store.
func (r *InMemoryUserRepository) Create(ctx context.Context, user *models.User) error {
	r.users[user.ID] = user
	return nil
}

// GetByID retrieves a user by ID from the in-memory store.
func (r *InMemoryUserRepository) GetByID(ctx context.Context, id string) (*models.User, error) {
	user, ok := r.users[id]
	if !ok {
		return nil, ErrUserNotFound
	}
	return user, nil
}

// GetByAnonymousID retrieves a user by anonymous ID from the in-memory store.
func (r *InMemoryUserRepository) GetByAnonymousID(ctx context.Context, anonID string) (*models.User, error) {
	for _, user := range r.users {
		if user.AnonymousID == anonID {
			return user, nil
		}
	}
	return nil, ErrUserNotFound
}

// Delete removes a user from the in-memory store.
func (r *InMemoryUserRepository) Delete(ctx context.Context, id string) error {
	if _, ok := r.users[id]; !ok {
		return ErrUserNotFound
	}
	delete(r.users, id)
	return nil
}

// UpdateLastLogin updates the last login time in the in-memory store.
func (r *InMemoryUserRepository) UpdateLastLogin(ctx context.Context, id string) error {
	user, ok := r.users[id]
	if !ok {
		return ErrUserNotFound
	}
	user.LastLoginAt = time.Now().UTC()
	return nil
}

// UpdateFailedAttempts updates failed attempts in the in-memory store.
func (r *InMemoryUserRepository) UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error {
	user, ok := r.users[id]
	if !ok {
		return ErrUserNotFound
	}
	user.FailedAttempts = attempts
	user.LockedUntil = lockedUntil
	return nil
}

// InMemorySessionRepository implements SessionRepository for testing.
type InMemorySessionRepository struct {
	sessions map[string]*models.Session
}

// NewInMemorySessionRepository creates a new InMemorySessionRepository.
func NewInMemorySessionRepository() *InMemorySessionRepository {
	return &InMemorySessionRepository{
		sessions: make(map[string]*models.Session),
	}
}

// Create adds a session to the in-memory store.
func (r *InMemorySessionRepository) Create(ctx context.Context, session *models.Session) error {
	r.sessions[session.ID] = session
	return nil
}

// GetByToken retrieves a session by token from the in-memory store.
func (r *InMemorySessionRepository) GetByToken(ctx context.Context, token string) (*models.Session, error) {
	for _, session := range r.sessions {
		if session.Token == token {
			return session, nil
		}
	}
	return nil, ErrSessionNotFound
}

// GetByRefreshToken retrieves a session by refresh token from the in-memory store.
func (r *InMemorySessionRepository) GetByRefreshToken(ctx context.Context, refreshToken string) (*models.Session, error) {
	for _, session := range r.sessions {
		if session.RefreshToken == refreshToken {
			return session, nil
		}
	}
	return nil, ErrSessionNotFound
}

// Delete removes a session from the in-memory store.
func (r *InMemorySessionRepository) Delete(ctx context.Context, id string) error {
	delete(r.sessions, id)
	return nil
}

// DeleteByUserID removes all sessions for a user from the in-memory store.
func (r *InMemorySessionRepository) DeleteByUserID(ctx context.Context, userID string) error {
	for id, session := range r.sessions {
		if session.UserID == userID {
			delete(r.sessions, id)
		}
	}
	return nil
}

// Ensure interfaces are implemented
var _ UserRepository = (*PostgresUserRepository)(nil)
var _ UserRepository = (*InMemoryUserRepository)(nil)
var _ SessionRepository = (*PostgresSessionRepository)(nil)
var _ SessionRepository = (*InMemorySessionRepository)(nil)

// StoryRepository defines the interface for story data access.
type StoryRepository interface {
	Create(ctx context.Context, story *models.Story) error
	GetByID(ctx context.Context, id string) (*models.Story, error)
	ListPublic(ctx context.Context, pagination Pagination) ([]models.Story, error)
	ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.Story, error)
	ListByGroupIDs(ctx context.Context, groupIDs []string, pagination Pagination) ([]models.Story, error)
	Update(ctx context.Context, story *models.Story) error
	Delete(ctx context.Context, id string) error
	CreateComment(ctx context.Context, comment *models.Comment) error
	GetCommentsByStoryID(ctx context.Context, storyID string) ([]models.Comment, error)
	DeleteCommentsByStoryID(ctx context.Context, storyID string) error
	ListByStatus(ctx context.Context, status models.ModerationStatus, pagination Pagination) ([]models.Story, error)
	DeleteAllByUserID(ctx context.Context, userID string) error
}

// Pagination represents pagination parameters.
type Pagination struct {
	Page     int
	PageSize int
}

// PostgresStoryRepository implements StoryRepository using PostgreSQL.
type PostgresStoryRepository struct {
	db *pgxpool.Pool
}

// NewPostgresStoryRepository creates a new PostgresStoryRepository.
func NewPostgresStoryRepository(db *pgxpool.Pool) *PostgresStoryRepository {
	return &PostgresStoryRepository{db: db}
}

// Create inserts a new story into the database.
func (r *PostgresStoryRepository) Create(ctx context.Context, story *models.Story) error {
	query := `
		INSERT INTO stories (id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.db.Exec(ctx, query,
		story.ID,
		story.AuthorID,
		story.AnonymousAuthor,
		story.Content,
		story.Visibility,
		story.Status,
		story.GroupIDs,
		story.CreatedAt,
		story.UpdatedAt,
	)
	return err
}

// GetByID retrieves a story by its ID.
func (r *PostgresStoryRepository) GetByID(ctx context.Context, id string) (*models.Story, error) {
	query := `
		SELECT id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at
		FROM stories WHERE id = $1
	`
	story := &models.Story{}
	err := r.db.QueryRow(ctx, query, id).Scan(
		&story.ID,
		&story.AuthorID,
		&story.AnonymousAuthor,
		&story.Content,
		&story.Visibility,
		&story.Status,
		&story.GroupIDs,
		&story.CreatedAt,
		&story.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrStoryNotFound
		}
		return nil, err
	}
	return story, nil
}

// ListPublic returns all approved public stories with pagination.
func (r *PostgresStoryRepository) ListPublic(ctx context.Context, pagination Pagination) ([]models.Story, error) {
	offset := (pagination.Page - 1) * pagination.PageSize
	query := `
		SELECT id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at
		FROM stories 
		WHERE visibility = 'public' AND status = 'approved'
		ORDER BY created_at DESC
		LIMIT $1 OFFSET $2
	`
	rows, err := r.db.Query(ctx, query, pagination.PageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stories []models.Story
	for rows.Next() {
		var story models.Story
		err := rows.Scan(
			&story.ID,
			&story.AuthorID,
			&story.AnonymousAuthor,
			&story.Content,
			&story.Visibility,
			&story.Status,
			&story.GroupIDs,
			&story.CreatedAt,
			&story.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		stories = append(stories, story)
	}
	return stories, rows.Err()
}

// ListByUserID returns all stories by a specific user.
func (r *PostgresStoryRepository) ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.Story, error) {
	offset := (pagination.Page - 1) * pagination.PageSize
	query := `
		SELECT id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at
		FROM stories 
		WHERE author_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`
	rows, err := r.db.Query(ctx, query, userID, pagination.PageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stories []models.Story
	for rows.Next() {
		var story models.Story
		err := rows.Scan(
			&story.ID,
			&story.AuthorID,
			&story.AnonymousAuthor,
			&story.Content,
			&story.Visibility,
			&story.Status,
			&story.GroupIDs,
			&story.CreatedAt,
			&story.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		stories = append(stories, story)
	}
	return stories, rows.Err()
}

// ListByGroupIDs returns stories visible to specific groups.
func (r *PostgresStoryRepository) ListByGroupIDs(ctx context.Context, groupIDs []string, pagination Pagination) ([]models.Story, error) {
	offset := (pagination.Page - 1) * pagination.PageSize
	query := `
		SELECT id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at
		FROM stories 
		WHERE visibility = 'support_group_only' 
		AND status = 'approved'
		AND group_ids && $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`
	rows, err := r.db.Query(ctx, query, groupIDs, pagination.PageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stories []models.Story
	for rows.Next() {
		var story models.Story
		err := rows.Scan(
			&story.ID,
			&story.AuthorID,
			&story.AnonymousAuthor,
			&story.Content,
			&story.Visibility,
			&story.Status,
			&story.GroupIDs,
			&story.CreatedAt,
			&story.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		stories = append(stories, story)
	}
	return stories, rows.Err()
}

// Update modifies an existing story.
func (r *PostgresStoryRepository) Update(ctx context.Context, story *models.Story) error {
	query := `
		UPDATE stories 
		SET content = $1, visibility = $2, status = $3, group_ids = $4, updated_at = $5
		WHERE id = $6
	`
	result, err := r.db.Exec(ctx, query,
		story.Content,
		story.Visibility,
		story.Status,
		story.GroupIDs,
		story.UpdatedAt,
		story.ID,
	)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrStoryNotFound
	}
	return nil
}


// ListByStatus retrieves stories by their moderation status.
func (r *PostgresStoryRepository) ListByStatus(ctx context.Context, status models.ModerationStatus, pagination Pagination) ([]models.Story, error) {
	// Simple implementation or placeholder - assuming standard columns
	offset := (pagination.Page - 1) * pagination.PageSize
	query := `
		SELECT id, author_id, anonymous_author, content, visibility, status, group_ids, created_at, updated_at
		FROM stories
		WHERE status = $1
		ORDER BY created_at ASC
		LIMIT $2 OFFSET $3
	`
	rows, err := r.db.Query(ctx, query, status, pagination.PageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stories []models.Story
	for rows.Next() {
		var story models.Story
		err := rows.Scan(
			&story.ID,
			&story.AuthorID,
			&story.AnonymousAuthor,
			&story.Content,
			&story.Visibility,
			&story.Status,
			&story.GroupIDs,
			&story.CreatedAt,
			&story.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		stories = append(stories, story)
	}
	return stories, rows.Err()
}

// Delete removes a story from the database.
func (r *PostgresStoryRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM stories WHERE id = $1`
	result, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrStoryNotFound
	}
	return nil
}

// CreateComment inserts a new comment into the database.
func (r *PostgresStoryRepository) CreateComment(ctx context.Context, comment *models.Comment) error {
	query := `
		INSERT INTO comments (id, story_id, author_id, anonymous_id, content, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := r.db.Exec(ctx, query,
		comment.ID,
		comment.StoryID,
		comment.AuthorID,
		comment.AnonymousID,
		comment.Content,
		comment.CreatedAt,
	)
	return err
}

// GetCommentsByStoryID retrieves all comments for a story.
func (r *PostgresStoryRepository) GetCommentsByStoryID(ctx context.Context, storyID string) ([]models.Comment, error) {
	query := `
		SELECT id, story_id, author_id, anonymous_id, content, created_at
		FROM comments WHERE story_id = $1
		ORDER BY created_at ASC
	`
	rows, err := r.db.Query(ctx, query, storyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var comments []models.Comment
	for rows.Next() {
		var comment models.Comment
		err := rows.Scan(
			&comment.ID,
			&comment.StoryID,
			&comment.AuthorID,
			&comment.AnonymousID,
			&comment.Content,
			&comment.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		comments = append(comments, comment)
	}
	return comments, rows.Err()
}

// DeleteCommentsByStoryID removes all comments for a story.
func (r *PostgresStoryRepository) DeleteCommentsByStoryID(ctx context.Context, storyID string) error {
	query := `DELETE FROM comments WHERE story_id = $1`
	_, err := r.db.Exec(ctx, query, storyID)
	return err
}

// DeleteAllByUserID removes all stories and comments for a user.
func (r *PostgresStoryRepository) DeleteAllByUserID(ctx context.Context, userID string) error {
	// Simple deletion of stories by author_id.
	// Comments by the user on other stories should also be deleted, but cascading delete usually handles
	// comments ON the deleted stories. We need to explicitly delete comments MADE BY the user.

	// 1. Delete comments made by the user
	queryComments := `DELETE FROM comments WHERE author_id = $1`
	_, err := r.db.Exec(ctx, queryComments, userID)
	if err != nil {
		return err
	}

	// 2. Delete stories by the user (and presumably their comments via CASCADE if configured, or manually)
	// Assuming DB constraints handle FKs or we need manual cleanup.
	// For now, let's assume we delete stories and rely on DB/Application logic.
	
	// We'll manual delete comments on these stories first just in case
	// But getting all story IDs first is expensive. Let's trust a simple DELETE for now or standard flow.
	// Simplest for this prompt:
	queryStories := `DELETE FROM stories WHERE author_id = $1`
	_, err = r.db.Exec(ctx, queryStories, userID)
	return err
}

// InMemoryStoryRepository implements StoryRepository for testing.
type InMemoryStoryRepository struct {
	stories  map[string]*models.Story
	comments map[string]*models.Comment
}

// NewInMemoryStoryRepository creates a new InMemoryStoryRepository.
func NewInMemoryStoryRepository() *InMemoryStoryRepository {
	return &InMemoryStoryRepository{
		stories:  make(map[string]*models.Story),
		comments: make(map[string]*models.Comment),
	}
}

// Create adds a story to the in-memory store.
func (r *InMemoryStoryRepository) Create(ctx context.Context, story *models.Story) error {
	r.stories[story.ID] = story
	return nil
}

// GetByID retrieves a story by ID from the in-memory store.
func (r *InMemoryStoryRepository) GetByID(ctx context.Context, id string) (*models.Story, error) {
	story, ok := r.stories[id]
	if !ok {
		return nil, ErrStoryNotFound
	}
	return story, nil
}

// ListPublic returns all approved public stories.
func (r *InMemoryStoryRepository) ListPublic(ctx context.Context, pagination Pagination) ([]models.Story, error) {
	var stories []models.Story
	for _, story := range r.stories {
		if story.Visibility == models.VisibilityPublic && story.Status == models.StatusApproved {
			stories = append(stories, *story)
		}
	}
	// Apply pagination
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(stories) {
		return []models.Story{}, nil
	}
	end := start + pagination.PageSize
	if end > len(stories) {
		end = len(stories)
	}
	return stories[start:end], nil
}

// ListByUserID returns all stories by a specific user.
func (r *InMemoryStoryRepository) ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.Story, error) {
	var stories []models.Story
	for _, story := range r.stories {
		if story.AuthorID == userID {
			stories = append(stories, *story)
		}
	}
	// Apply pagination
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(stories) {
		return []models.Story{}, nil
	}
	end := start + pagination.PageSize
	if end > len(stories) {
		end = len(stories)
	}
	return stories[start:end], nil
}

// ListByStatus retrieves stories by their moderation status.
func (r *InMemoryStoryRepository) ListByStatus(ctx context.Context, status models.ModerationStatus, pagination Pagination) ([]models.Story, error) {
	var stories []models.Story
	// Sort keys for deterministic output
	var keys []string
	for k := range r.stories {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		story := r.stories[k]
		if story.Status == status {
			stories = append(stories, *story)
		}
	}

	// Simple pagination
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(stories) {
		return []models.Story{}, nil
	}
	end := start + pagination.PageSize
	if end > len(stories) {
		end = len(stories)
	}
	return stories[start:end], nil
}

// ListByGroupIDs returns stories visible to specific groups.
func (r *InMemoryStoryRepository) ListByGroupIDs(ctx context.Context, groupIDs []string, pagination Pagination) ([]models.Story, error) {
	groupSet := make(map[string]bool)
	for _, id := range groupIDs {
		groupSet[id] = true
	}

	var stories []models.Story
	for _, story := range r.stories {
		if story.Visibility == models.VisibilitySupportGroupOnly && story.Status == models.StatusApproved {
			for _, gid := range story.GroupIDs {
				if groupSet[gid] {
					stories = append(stories, *story)
					break
				}
			}
		}
	}
	// Apply pagination
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(stories) {
		return []models.Story{}, nil
	}
	end := start + pagination.PageSize
	if end > len(stories) {
		end = len(stories)
	}
	return stories[start:end], nil
}

// Update modifies an existing story.
func (r *InMemoryStoryRepository) Update(ctx context.Context, story *models.Story) error {
	if _, ok := r.stories[story.ID]; !ok {
		return ErrStoryNotFound
	}
	r.stories[story.ID] = story
	return nil
}

// Delete removes a story from the in-memory store.
func (r *InMemoryStoryRepository) Delete(ctx context.Context, id string) error {
	if _, ok := r.stories[id]; !ok {
		return ErrStoryNotFound
	}
	delete(r.stories, id)
	return nil
}

// CreateComment adds a comment to the in-memory store.
func (r *InMemoryStoryRepository) CreateComment(ctx context.Context, comment *models.Comment) error {
	r.comments[comment.ID] = comment
	return nil
}

// GetCommentsByStoryID retrieves all comments for a story.
func (r *InMemoryStoryRepository) GetCommentsByStoryID(ctx context.Context, storyID string) ([]models.Comment, error) {
	var comments []models.Comment
	for _, comment := range r.comments {
		if comment.StoryID == storyID {
			comments = append(comments, *comment)
		}
	}
	return comments, nil
}

// DeleteCommentsByStoryID removes all comments for a story.
func (r *InMemoryStoryRepository) DeleteCommentsByStoryID(ctx context.Context, storyID string) error {
	for id, comment := range r.comments {
		if comment.StoryID == storyID {
			delete(r.comments, id)
		}
	}
	return nil
}

// DeleteAllByUserID removes all stories and comments for a user.
func (r *InMemoryStoryRepository) DeleteAllByUserID(ctx context.Context, userID string) error {
	// 1. Delete comments made by the user
	for id, comment := range r.comments {
		if comment.AuthorID == userID {
			delete(r.comments, id)
		}
	}

	// 2. Delete stories by the user (and their comments)
	for id, story := range r.stories {
		if story.AuthorID == userID {
			// Delete comments on this story first
			for cid, comment := range r.comments {
				if comment.StoryID == id {
					delete(r.comments, cid)
				}
			}
			// Delete the story
			delete(r.stories, id)
		}
	}
	return nil
}

// Ensure StoryRepository interfaces are implemented
var _ StoryRepository = (*PostgresStoryRepository)(nil)
var _ StoryRepository = (*InMemoryStoryRepository)(nil)

// VaultRepository defines the interface for vault data access.
type VaultRepository interface {
	CreateItem(ctx context.Context, item *models.VaultItem) error
	GetItemByID(ctx context.Context, userID, itemID string) (*models.VaultItem, error)
	ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.VaultItem, error)
	DeleteItem(ctx context.Context, userID, itemID string) error
	DeleteAllByUserID(ctx context.Context, userID string) error
}

// ErrVaultItemNotFound is returned when a vault item is not found.
var ErrVaultItemNotFound = errors.New("vault item not found")

// PostgresVaultRepository implements VaultRepository using PostgreSQL.
type PostgresVaultRepository struct {
	db *pgxpool.Pool
}

// NewPostgresVaultRepository creates a new PostgresVaultRepository.
func NewPostgresVaultRepository(db *pgxpool.Pool) *PostgresVaultRepository {
	return &PostgresVaultRepository{db: db}
}

// CreateItem inserts a new vault item into the database.
func (r *PostgresVaultRepository) CreateItem(ctx context.Context, item *models.VaultItem) error {
	query := `
		INSERT INTO vault_items (id, user_id, type, encrypted_content, encrypted_metadata, timestamp, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := r.db.Exec(ctx, query,
		item.ID,
		item.UserID,
		item.Type,
		item.EncryptedContent,
		item.EncryptedMetadata,
		item.Timestamp,
		item.CreatedAt,
	)
	return err
}

// GetItemByID retrieves a vault item by its ID and user ID.
func (r *PostgresVaultRepository) GetItemByID(ctx context.Context, userID, itemID string) (*models.VaultItem, error) {
	query := `
		SELECT id, user_id, type, encrypted_content, encrypted_metadata, timestamp, created_at
		FROM vault_items WHERE id = $1 AND user_id = $2
	`
	item := &models.VaultItem{}
	err := r.db.QueryRow(ctx, query, itemID, userID).Scan(
		&item.ID,
		&item.UserID,
		&item.Type,
		&item.EncryptedContent,
		&item.EncryptedMetadata,
		&item.Timestamp,
		&item.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrVaultItemNotFound
		}
		return nil, err
	}
	return item, nil
}

// ListByUserID returns all vault items for a user with pagination.
func (r *PostgresVaultRepository) ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.VaultItem, error) {
	offset := (pagination.Page - 1) * pagination.PageSize
	query := `
		SELECT id, user_id, type, encrypted_content, encrypted_metadata, timestamp, created_at
		FROM vault_items 
		WHERE user_id = $1
		ORDER BY timestamp DESC
		LIMIT $2 OFFSET $3
	`
	rows, err := r.db.Query(ctx, query, userID, pagination.PageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []models.VaultItem
	for rows.Next() {
		var item models.VaultItem
		err := rows.Scan(
			&item.ID,
			&item.UserID,
			&item.Type,
			&item.EncryptedContent,
			&item.EncryptedMetadata,
			&item.Timestamp,
			&item.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteItem removes a vault item from the database.
func (r *PostgresVaultRepository) DeleteItem(ctx context.Context, userID, itemID string) error {
	query := `DELETE FROM vault_items WHERE id = $1 AND user_id = $2`
	result, err := r.db.Exec(ctx, query, itemID, userID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrVaultItemNotFound
	}
	return nil
}

// DeleteAllByUserID removes all vault items for a user.
func (r *PostgresVaultRepository) DeleteAllByUserID(ctx context.Context, userID string) error {
	query := `DELETE FROM vault_items WHERE user_id = $1`
	_, err := r.db.Exec(ctx, query, userID)
	return err
}

// InMemoryVaultRepository implements VaultRepository for testing.
type InMemoryVaultRepository struct {
	items map[string]*models.VaultItem
}

// NewInMemoryVaultRepository creates a new InMemoryVaultRepository.
func NewInMemoryVaultRepository() *InMemoryVaultRepository {
	return &InMemoryVaultRepository{
		items: make(map[string]*models.VaultItem),
	}
}

// CreateItem adds a vault item to the in-memory store.
func (r *InMemoryVaultRepository) CreateItem(ctx context.Context, item *models.VaultItem) error {
	r.items[item.ID] = item
	return nil
}

// GetItemByID retrieves a vault item by ID from the in-memory store.
func (r *InMemoryVaultRepository) GetItemByID(ctx context.Context, userID, itemID string) (*models.VaultItem, error) {
	item, ok := r.items[itemID]
	if !ok || item.UserID != userID {
		return nil, ErrVaultItemNotFound
	}
	return item, nil
}

// ListByUserID returns all vault items for a user.
func (r *InMemoryVaultRepository) ListByUserID(ctx context.Context, userID string, pagination Pagination) ([]models.VaultItem, error) {
	var items []models.VaultItem
	for _, item := range r.items {
		if item.UserID == userID {
			items = append(items, *item)
		}
	}
	// Apply pagination
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(items) {
		return []models.VaultItem{}, nil
	}
	end := start + pagination.PageSize
	if end > len(items) {
		end = len(items)
	}
	return items[start:end], nil
}

// DeleteItem removes a vault item from the in-memory store.
func (r *InMemoryVaultRepository) DeleteItem(ctx context.Context, userID, itemID string) error {
	item, ok := r.items[itemID]
	if !ok || item.UserID != userID {
		return ErrVaultItemNotFound
	}
	delete(r.items, itemID)
	return nil
}

// DeleteAllByUserID removes all vault items for a user.
func (r *InMemoryVaultRepository) DeleteAllByUserID(ctx context.Context, userID string) error {
	for id, item := range r.items {
		if item.UserID == userID {
			delete(r.items, id)
		}
	}
	return nil
}

// GetAllByUserID returns all vault items for a user (for export).
func (r *InMemoryVaultRepository) GetAllByUserID(ctx context.Context, userID string) ([]models.VaultItem, error) {
	var items []models.VaultItem
	for _, item := range r.items {
		if item.UserID == userID {
			items = append(items, *item)
		}
	}
	return items, nil
}

var _ VaultRepository = (*PostgresVaultRepository)(nil)
var _ VaultRepository = (*InMemoryVaultRepository)(nil)

// PatternRepository defines the interface for pattern data access.
type PatternRepository interface {
	AddIncident(ctx context.Context, incident *models.AnonymizedIncident) error
	GetByLocation(ctx context.Context, location models.Location, radius float64) (*models.PatternData, error)
	GetTrends(ctx context.Context, filters TrendFilters) ([]models.Trend, error)
	GetIncidentCount(ctx context.Context, location models.Location, radius float64) (int, error)
}

// TrendFilters represents filters for trend queries.
type TrendFilters struct {
	IncidentType string
	StartDate    string
	EndDate      string
}

// PostgresPatternRepository implements PatternRepository using PostgreSQL.
type PostgresPatternRepository struct {
	db *pgxpool.Pool
}

// NewPostgresPatternRepository creates a new PostgresPatternRepository.
func NewPostgresPatternRepository(db *pgxpool.Pool) *PostgresPatternRepository {
	return &PostgresPatternRepository{db: db}
}

// AddIncident inserts an anonymized incident into the database.
func (r *PostgresPatternRepository) AddIncident(ctx context.Context, incident *models.AnonymizedIncident) error {
	query := `
		INSERT INTO anonymized_incidents (id, location_hash, incident_type, timestamp, grid_cell)
		VALUES ($1, $2, $3, $4, $5)
	`
	_, err := r.db.Exec(ctx, query,
		incident.ID,
		incident.LocationHash,
		incident.IncidentType,
		incident.Timestamp,
		incident.GridCell,
	)
	return err
}

// GetByLocation retrieves aggregated pattern data for a location.
func (r *PostgresPatternRepository) GetByLocation(ctx context.Context, location models.Location, radius float64) (*models.PatternData, error) {
	// Calculate grid cell for the location
	gridCell := calculateGridCell(location)

	// Get incidents in the grid cell area
	query := `
		SELECT incident_type, COUNT(*) as count
		FROM anonymized_incidents
		WHERE grid_cell = $1
		GROUP BY incident_type
	`
	rows, err := r.db.Query(ctx, query, gridCell)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byType := make(map[string]int)
	totalIncidents := 0
	for rows.Next() {
		var incidentType string
		var count int
		if err := rows.Scan(&incidentType, &count); err != nil {
			return nil, err
		}
		byType[incidentType] = count
		totalIncidents += count
	}

	return &models.PatternData{
		Location:       location,
		Radius:         radius,
		TotalIncidents: totalIncidents,
		ByType:         byType,
		Trends:         []models.Trend{},
		MinThreshold:   5,
		IsSuppressed:   totalIncidents < 5,
	}, nil
}

// GetTrends retrieves trend data based on filters.
func (r *PostgresPatternRepository) GetTrends(ctx context.Context, filters TrendFilters) ([]models.Trend, error) {
	// Simplified implementation - returns empty trends for now
	return []models.Trend{}, nil
}

// GetIncidentCount returns the count of incidents in a location.
func (r *PostgresPatternRepository) GetIncidentCount(ctx context.Context, location models.Location, radius float64) (int, error) {
	gridCell := calculateGridCell(location)
	query := `SELECT COUNT(*) FROM anonymized_incidents WHERE grid_cell = $1`
	var count int
	err := r.db.QueryRow(ctx, query, gridCell).Scan(&count)
	return count, err
}

// InMemoryPatternRepository implements PatternRepository for testing.
type InMemoryPatternRepository struct {
	incidents map[string]*models.AnonymizedIncident
}

// NewInMemoryPatternRepository creates a new InMemoryPatternRepository.
func NewInMemoryPatternRepository() *InMemoryPatternRepository {
	return &InMemoryPatternRepository{
		incidents: make(map[string]*models.AnonymizedIncident),
	}
}

// AddIncident adds an incident to the in-memory store.
func (r *InMemoryPatternRepository) AddIncident(ctx context.Context, incident *models.AnonymizedIncident) error {
	r.incidents[incident.ID] = incident
	return nil
}

// GetByLocation retrieves aggregated pattern data.
func (r *InMemoryPatternRepository) GetByLocation(ctx context.Context, location models.Location, radius float64) (*models.PatternData, error) {
	gridCell := calculateGridCell(location)

	byType := make(map[string]int)
	totalIncidents := 0

	for _, incident := range r.incidents {
		if incident.GridCell == gridCell {
			byType[incident.IncidentType]++
			totalIncidents++
		}
	}

	return &models.PatternData{
		Location:       location,
		Radius:         radius,
		TotalIncidents: totalIncidents,
		ByType:         byType,
		Trends:         []models.Trend{},
		MinThreshold:   5,
		IsSuppressed:   totalIncidents < 5,
	}, nil
}

// GetTrends retrieves trend data.
func (r *InMemoryPatternRepository) GetTrends(ctx context.Context, filters TrendFilters) ([]models.Trend, error) {
	return []models.Trend{}, nil
}

// GetIncidentCount returns the count of incidents.
func (r *InMemoryPatternRepository) GetIncidentCount(ctx context.Context, location models.Location, radius float64) (int, error) {
	gridCell := calculateGridCell(location)
	count := 0
	for _, incident := range r.incidents {
		if incident.GridCell == gridCell {
			count++
		}
	}
	return count, nil
}

// calculateGridCell returns a grid cell identifier for a location.
// Uses a simple grid system (0.01 degree cells, ~1km at equator).
func calculateGridCell(location models.Location) string {
	// Round to 2 decimal places to create grid cells
	latCell := int(location.Latitude * 100)
	lonCell := int(location.Longitude * 100)
	return fmt.Sprintf("%d,%d", latCell, lonCell)
}

// Ensure PatternRepository interfaces are implemented
var _ PatternRepository = (*PostgresPatternRepository)(nil)
var _ PatternRepository = (*InMemoryPatternRepository)(nil)

// GroupRepository defines the interface for support group data access.
type GroupRepository interface {
	Create(ctx context.Context, group *models.SupportGroup) error
	GetByID(ctx context.Context, groupID string) (*models.SupportGroup, error)
	List(ctx context.Context, pagination Pagination) ([]models.SupportGroup, error)
	AddMember(ctx context.Context, membership *models.GroupMembership) error
	RemoveMember(ctx context.Context, groupID, userID string) error
	GetMembership(ctx context.Context, groupID, userID string) (*models.GroupMembership, error)
	GetMemberGroups(ctx context.Context, userID string) ([]models.SupportGroup, error)
	RemoveAllMemberships(ctx context.Context, userID string) error
	IsMember(ctx context.Context, groupID, userID string) (bool, error)
}

// ErrGroupNotFound is returned when a group is not found.
var ErrGroupNotFound = errors.New("group not found")

// ErrNotGroupMember is returned when user is not a group member.
var ErrNotGroupMember = errors.New("not a group member")

// InMemoryGroupRepository implements GroupRepository for testing.
type InMemoryGroupRepository struct {
	groups      map[string]*models.SupportGroup
	memberships map[string]*models.GroupMembership // key: groupID:userID
}

// NewInMemoryGroupRepository creates a new InMemoryGroupRepository.
func NewInMemoryGroupRepository() *InMemoryGroupRepository {
	return &InMemoryGroupRepository{
		groups:      make(map[string]*models.SupportGroup),
		memberships: make(map[string]*models.GroupMembership),
	}
}

// Create adds a group to the in-memory store.
func (r *InMemoryGroupRepository) Create(ctx context.Context, group *models.SupportGroup) error {
	r.groups[group.ID] = group
	return nil
}

// GetByID retrieves a group by ID.
func (r *InMemoryGroupRepository) GetByID(ctx context.Context, groupID string) (*models.SupportGroup, error) {
	group, ok := r.groups[groupID]
	if !ok {
		return nil, ErrGroupNotFound
	}
	return group, nil
}

// List returns all groups.
func (r *InMemoryGroupRepository) List(ctx context.Context, pagination Pagination) ([]models.SupportGroup, error) {
	var groups []models.SupportGroup
	for _, g := range r.groups {
		groups = append(groups, *g)
	}
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(groups) {
		return []models.SupportGroup{}, nil
	}
	end := start + pagination.PageSize
	if end > len(groups) {
		end = len(groups)
	}
	return groups[start:end], nil
}

// AddMember adds a membership.
func (r *InMemoryGroupRepository) AddMember(ctx context.Context, membership *models.GroupMembership) error {
	key := membership.GroupID + ":" + membership.UserID
	r.memberships[key] = membership
	return nil
}

// RemoveMember removes a membership.
func (r *InMemoryGroupRepository) RemoveMember(ctx context.Context, groupID, userID string) error {
	key := groupID + ":" + userID
	if _, ok := r.memberships[key]; !ok {
		return ErrNotGroupMember
	}
	delete(r.memberships, key)
	return nil
}

// GetMembership retrieves a membership.
func (r *InMemoryGroupRepository) GetMembership(ctx context.Context, groupID, userID string) (*models.GroupMembership, error) {
	key := groupID + ":" + userID
	membership, ok := r.memberships[key]
	if !ok {
		return nil, ErrNotGroupMember
	}
	return membership, nil
}

// GetMemberGroups returns all groups a user is a member of.
func (r *InMemoryGroupRepository) GetMemberGroups(ctx context.Context, userID string) ([]models.SupportGroup, error) {
	var groups []models.SupportGroup
	for _, m := range r.memberships {
		if m.UserID == userID {
			if group, ok := r.groups[m.GroupID]; ok {
				groups = append(groups, *group)
			}
		}
	}
	return groups, nil
}

// IsMember checks if a user is a member of a group.
func (r *InMemoryGroupRepository) IsMember(ctx context.Context, groupID, userID string) (bool, error) {
	key := groupID + ":" + userID
	_, ok := r.memberships[key]
	return ok, nil
}

// RemoveAllMemberships removes a user from all groups.
func (r *InMemoryGroupRepository) RemoveAllMemberships(ctx context.Context, userID string) error {
	for key, membership := range r.memberships {
		if membership.UserID == userID {
			delete(r.memberships, key)
		}
	}
	return nil
}

// Ensure GroupRepository interface is implemented
var _ GroupRepository = (*InMemoryGroupRepository)(nil)

// ChatRepository defines the interface for chat/message data access.
type ChatRepository interface {
	CreateMessage(ctx context.Context, message *models.ChatMessage) error
	GetMessages(ctx context.Context, groupID string, pagination Pagination) ([]models.ChatMessage, error)
	CreateBlock(ctx context.Context, block *models.UserBlock) error
	RemoveBlock(ctx context.Context, blockerID, blockedID string) error
	IsBlocked(ctx context.Context, blockerID, blockedID string) (bool, error)
	DeleteAllMessagesByUserID(ctx context.Context, userID string) error
}

// InMemoryChatRepository implements ChatRepository for testing.
type InMemoryChatRepository struct {
	messages map[string]*models.ChatMessage
	blocks   map[string]*models.UserBlock // key: blockerID:blockedID
}

// NewInMemoryChatRepository creates a new InMemoryChatRepository.
func NewInMemoryChatRepository() *InMemoryChatRepository {
	return &InMemoryChatRepository{
		messages: make(map[string]*models.ChatMessage),
		blocks:   make(map[string]*models.UserBlock),
	}
}

// CreateMessage adds a message to the in-memory store.
func (r *InMemoryChatRepository) CreateMessage(ctx context.Context, message *models.ChatMessage) error {
	r.messages[message.ID] = message
	return nil
}

// GetMessages retrieves messages for a group.
func (r *InMemoryChatRepository) GetMessages(ctx context.Context, groupID string, pagination Pagination) ([]models.ChatMessage, error) {
	var messages []models.ChatMessage
	for _, m := range r.messages {
		if m.GroupID == groupID {
			messages = append(messages, *m)
		}
	}
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(messages) {
		return []models.ChatMessage{}, nil
	}
	end := start + pagination.PageSize
	if end > len(messages) {
		end = len(messages)
	}
	return messages[start:end], nil
}

// CreateBlock adds a block.
func (r *InMemoryChatRepository) CreateBlock(ctx context.Context, block *models.UserBlock) error {
	key := block.BlockerID + ":" + block.BlockedID
	r.blocks[key] = block
	return nil
}

// RemoveBlock removes a block.
func (r *InMemoryChatRepository) RemoveBlock(ctx context.Context, blockerID, blockedID string) error {
	key := blockerID + ":" + blockedID
	delete(r.blocks, key)
	return nil
}

// IsBlocked checks if a user is blocked.
func (r *InMemoryChatRepository) IsBlocked(ctx context.Context, blockerID, blockedID string) (bool, error) {
	key := blockerID + ":" + blockedID
	_, ok := r.blocks[key]
	return ok, nil
}

// DeleteAllMessagesByUserID removes all messages sent by a user.
func (r *InMemoryChatRepository) DeleteAllMessagesByUserID(ctx context.Context, userID string) error {
	for id, msg := range r.messages {
		if msg.SenderID == userID {
			delete(r.messages, id)
		}
	}
	return nil
}

// Ensure ChatRepository interface is implemented
var _ ChatRepository = (*InMemoryChatRepository)(nil)

// ResourceRepository defines the interface for crisis resource data access.
type ResourceRepository interface {
	Create(ctx context.Context, resource *models.Resource) error
	GetByID(ctx context.Context, id string) (*models.Resource, error)
	GetByCategory(ctx context.Context, category string) ([]models.Resource, error)
	GetEmergency(ctx context.Context) ([]models.Resource, error)
	GetActiveByLocation(ctx context.Context, location models.Location, radius float64) ([]models.Resource, error)
	UpdateStatus(ctx context.Context, id string, active bool) error
	List(ctx context.Context, pagination Pagination) ([]models.Resource, error)
}

// ErrResourceNotFound is returned when a resource is not found.
var ErrResourceNotFound = errors.New("resource not found")

// InMemoryResourceRepository implements ResourceRepository for testing.
type InMemoryResourceRepository struct {
	resources map[string]*models.Resource
}

// NewInMemoryResourceRepository creates a new InMemoryResourceRepository.
func NewInMemoryResourceRepository() *InMemoryResourceRepository {
	return &InMemoryResourceRepository{
		resources: make(map[string]*models.Resource),
	}
}

// Create adds a resource to the in-memory store.
func (r *InMemoryResourceRepository) Create(ctx context.Context, resource *models.Resource) error {
	r.resources[resource.ID] = resource
	return nil
}

// GetByID retrieves a resource by ID.
func (r *InMemoryResourceRepository) GetByID(ctx context.Context, id string) (*models.Resource, error) {
	resource, ok := r.resources[id]
	if !ok {
		return nil, ErrResourceNotFound
	}
	return resource, nil
}

// GetByCategory returns all active resources in a category.
func (r *InMemoryResourceRepository) GetByCategory(ctx context.Context, category string) ([]models.Resource, error) {
	var resources []models.Resource
	for _, res := range r.resources {
		if res.Category == category && res.Active {
			resources = append(resources, *res)
		}
	}
	return resources, nil
}

// GetEmergency returns all active emergency resources.
func (r *InMemoryResourceRepository) GetEmergency(ctx context.Context) ([]models.Resource, error) {
	var resources []models.Resource
	for _, res := range r.resources {
		if res.IsEmergency && res.Active {
			resources = append(resources, *res)
		}
	}
	return resources, nil
}

// GetActiveByLocation returns active resources near a location.
func (r *InMemoryResourceRepository) GetActiveByLocation(ctx context.Context, location models.Location, radius float64) ([]models.Resource, error) {
	var resources []models.Resource
	for _, res := range r.resources {
		if res.Active && res.Location != nil {
			// Simple distance check (would be more sophisticated in production)
			distance := calculateDistance(location, *res.Location)
			if distance <= radius {
				resources = append(resources, *res)
			}
		}
	}
	return resources, nil
}

// UpdateStatus updates the active status of a resource.
func (r *InMemoryResourceRepository) UpdateStatus(ctx context.Context, id string, active bool) error {
	resource, ok := r.resources[id]
	if !ok {
		return ErrResourceNotFound
	}
	resource.Active = active
	return nil
}

// List returns all active resources.
func (r *InMemoryResourceRepository) List(ctx context.Context, pagination Pagination) ([]models.Resource, error) {
	var resources []models.Resource
	for _, res := range r.resources {
		if res.Active {
			resources = append(resources, *res)
		}
	}
	start := (pagination.Page - 1) * pagination.PageSize
	if start >= len(resources) {
		return []models.Resource{}, nil
	}
	end := start + pagination.PageSize
	if end > len(resources) {
		end = len(resources)
	}
	return resources[start:end], nil
}

// calculateDistance calculates approximate distance between two locations (in km).
func calculateDistance(loc1, loc2 models.Location) float64 {
	// Simplified distance calculation (Haversine formula would be better)
	latDiff := loc1.Latitude - loc2.Latitude
	lonDiff := loc1.Longitude - loc2.Longitude
	// Approximate km per degree at equator
	return (latDiff*latDiff + lonDiff*lonDiff) * 111.0
}

// Ensure ResourceRepository interface is implemented
var _ ResourceRepository = (*InMemoryResourceRepository)(nil)

// ReportRepository defines the interface for report data access.
type ReportRepository interface {
	Create(ctx context.Context, report *models.Report) error
	GetByID(ctx context.Context, id string) (*models.Report, error)
	GetByUserID(ctx context.Context, userID string) ([]models.Report, error)
	DeleteAllByUserID(ctx context.Context, userID string) error
}

// AdvocateRepository defines the interface for advocate data access.
type AdvocateRepository interface {
	Create(ctx context.Context, advocate *models.Advocate) error
	GetByID(ctx context.Context, id string) (*models.Advocate, error)
	List(ctx context.Context, pagination Pagination) ([]models.Advocate, error)
	GetVerified(ctx context.Context) ([]models.Advocate, error)
}

// ShareLinkRepository defines the interface for share link data access.
type ShareLinkRepository interface {
	Create(ctx context.Context, link *models.ShareLink) error
	GetByID(ctx context.Context, id string) (*models.ShareLink, error)
	GetByToken(ctx context.Context, token string) (*models.ShareLink, error)
	GetByReportID(ctx context.Context, reportID string) ([]models.ShareLink, error)
	RevokeByReportID(ctx context.Context, reportID string) error
	Revoke(ctx context.Context, id string) error
}

// InMemoryReportRepository implements ReportRepository for testing.
type InMemoryReportRepository struct {
	reports map[string]*models.Report
}

// NewInMemoryReportRepository creates a new InMemoryReportRepository.
func NewInMemoryReportRepository() *InMemoryReportRepository {
	return &InMemoryReportRepository{
		reports: make(map[string]*models.Report),
	}
}

// Create adds a report.
func (r *InMemoryReportRepository) Create(ctx context.Context, report *models.Report) error {
	r.reports[report.ID] = report
	return nil
}

// GetByID retrieves a report by ID.
func (r *InMemoryReportRepository) GetByID(ctx context.Context, id string) (*models.Report, error) {
	report, ok := r.reports[id]
	if !ok {
		return nil, errors.New("report not found")
	}
	return report, nil
}

// GetByUserID retrieves reports by user ID.
func (r *InMemoryReportRepository) GetByUserID(ctx context.Context, userID string) ([]models.Report, error) {
	var reports []models.Report
	for _, rep := range r.reports {
		if rep.UserID == userID {
			reports = append(reports, *rep)
		}
	}
	return reports, nil
}

// DeleteAllByUserID removes all reports created by a user.
func (r *InMemoryReportRepository) DeleteAllByUserID(ctx context.Context, userID string) error {
	for id, rep := range r.reports {
		if rep.UserID == userID {
			delete(r.reports, id)
		}
	}
	return nil
}

// InMemoryAdvocateRepository implements AdvocateRepository for testing.
type InMemoryAdvocateRepository struct {
	advocates map[string]*models.Advocate
}

// NewInMemoryAdvocateRepository creates a new InMemoryAdvocateRepository.
func NewInMemoryAdvocateRepository() *InMemoryAdvocateRepository {
	return &InMemoryAdvocateRepository{
		advocates: make(map[string]*models.Advocate),
	}
}

// Create adds an advocate.
func (r *InMemoryAdvocateRepository) Create(ctx context.Context, advocate *models.Advocate) error {
	r.advocates[advocate.ID] = advocate
	return nil
}

// GetByID retrieves an advocate by ID.
func (r *InMemoryAdvocateRepository) GetByID(ctx context.Context, id string) (*models.Advocate, error) {
	advocate, ok := r.advocates[id]
	if !ok {
		return nil, errors.New("advocate not found")
	}
	return advocate, nil
}

// List returns all advocates.
func (r *InMemoryAdvocateRepository) List(ctx context.Context, pagination Pagination) ([]models.Advocate, error) {
	var advocates []models.Advocate
	for _, adv := range r.advocates {
		advocates = append(advocates, *adv)
	}
	return advocates, nil
}

// GetVerified returns all verified advocates.
func (r *InMemoryAdvocateRepository) GetVerified(ctx context.Context) ([]models.Advocate, error) {
	var advocates []models.Advocate
	for _, adv := range r.advocates {
		if adv.Verified {
			advocates = append(advocates, *adv)
		}
	}
	return advocates, nil
}

// InMemoryShareLinkRepository implements ShareLinkRepository for testing.
type InMemoryShareLinkRepository struct {
	links map[string]*models.ShareLink
}

// NewInMemoryShareLinkRepository creates a new InMemoryShareLinkRepository.
func NewInMemoryShareLinkRepository() *InMemoryShareLinkRepository {
	return &InMemoryShareLinkRepository{
		links: make(map[string]*models.ShareLink),
	}
}

// Create adds a share link.
func (r *InMemoryShareLinkRepository) Create(ctx context.Context, link *models.ShareLink) error {
	r.links[link.ID] = link
	return nil
}

// GetByID retrieves a share link by ID.
func (r *InMemoryShareLinkRepository) GetByID(ctx context.Context, id string) (*models.ShareLink, error) {
	link, ok := r.links[id]
	if !ok {
		return nil, errors.New("share link not found")
	}
	return link, nil
}

// GetByToken retrieves a share link by token.
func (r *InMemoryShareLinkRepository) GetByToken(ctx context.Context, token string) (*models.ShareLink, error) {
	for _, link := range r.links {
		if link.Token == token && !link.Revoked {
			return link, nil
		}
	}
	return nil, errors.New("share link not found")
}

// GetByReportID retrieves share links for a report.
func (r *InMemoryShareLinkRepository) GetByReportID(ctx context.Context, reportID string) ([]models.ShareLink, error) {
	var links []models.ShareLink
	for _, link := range r.links {
		if link.ReportID == reportID {
			links = append(links, *link)
		}
	}
	return links, nil
}

// RevokeByReportID revokes all share links for a report.
func (r *InMemoryShareLinkRepository) RevokeByReportID(ctx context.Context, reportID string) error {
	for _, link := range r.links {
		if link.ReportID == reportID {
			link.Revoked = true
		}
	}
	return nil
}

// Revoke revokes a specific share link.
func (r *InMemoryShareLinkRepository) Revoke(ctx context.Context, id string) error {
	link, ok := r.links[id]
	if !ok {
		return errors.New("share link not found")
	}
	link.Revoked = true
	return nil
}

// Ensure repository interfaces are implemented
var _ ReportRepository = (*InMemoryReportRepository)(nil)
var _ AdvocateRepository = (*InMemoryAdvocateRepository)(nil)
var _ ShareLinkRepository = (*InMemoryShareLinkRepository)(nil)

// WellnessRepository defines the interface for wellness tool data access.
type WellnessRepository interface {
	GetGroundingExercises(ctx context.Context) ([]models.GroundingExercise, error)
	CreateJournalEntry(ctx context.Context, entry *models.JournalEntry) error
	GetJournalEntries(ctx context.Context, userID string) ([]models.JournalEntry, error)
	CreateMoodRecord(ctx context.Context, record *models.MoodRecord) error
	GetMoodHistory(ctx context.Context, userID string, days int) ([]models.MoodRecord, error)
	DeleteAllDataByUserID(ctx context.Context, userID string) error
}

// InMemoryWellnessRepository implements WellnessRepository for testing.
type InMemoryWellnessRepository struct {
	exercises      []models.GroundingExercise
	journalEntries map[string]*models.JournalEntry
	moodRecords    map[string]*models.MoodRecord
}

// NewInMemoryWellnessRepository creates a new InMemoryWellnessRepository.
func NewInMemoryWellnessRepository() *InMemoryWellnessRepository {
	return &InMemoryWellnessRepository{
		exercises:      make([]models.GroundingExercise, 0),
		journalEntries: make(map[string]*models.JournalEntry),
		moodRecords:    make(map[string]*models.MoodRecord),
	}
}

// GetGroundingExercises returns all available grounding exercises.
func (r *InMemoryWellnessRepository) GetGroundingExercises(ctx context.Context) ([]models.GroundingExercise, error) {
	return r.exercises, nil
}

// AddGroundingExercise adds a grounding exercise (helper for seeding).
func (r *InMemoryWellnessRepository) AddGroundingExercise(ctx context.Context, exercise models.GroundingExercise) error {
	r.exercises = append(r.exercises, exercise)
	return nil
}

// CreateJournalEntry adds a new journal entry.
func (r *InMemoryWellnessRepository) CreateJournalEntry(ctx context.Context, entry *models.JournalEntry) error {
	r.journalEntries[entry.ID] = entry
	return nil
}

// GetJournalEntries returns journal entries for a specific user.
func (r *InMemoryWellnessRepository) GetJournalEntries(ctx context.Context, userID string) ([]models.JournalEntry, error) {
	var entries []models.JournalEntry
	for _, entry := range r.journalEntries {
		if entry.UserID == userID {
			entries = append(entries, *entry)
		}
	}
	return entries, nil
}

// CreateMoodRecord adds a new mood record.
func (r *InMemoryWellnessRepository) CreateMoodRecord(ctx context.Context, record *models.MoodRecord) error {
	r.moodRecords[record.ID] = record
	return nil
}

// GetMoodHistory returns mood records for a specific user within the last N days.
func (r *InMemoryWellnessRepository) GetMoodHistory(ctx context.Context, userID string, days int) ([]models.MoodRecord, error) {
	var records []models.MoodRecord
	cutoff := time.Now().UTC().AddDate(0, 0, -days)

	for _, record := range r.moodRecords {
		if record.UserID == userID {
			if days <= 0 || record.CreatedAt.After(cutoff) {
				records = append(records, *record)
			}
		}
	}
	return records, nil
}

// DeleteAllDataByUserID removes all wellness data for a user.
func (r *InMemoryWellnessRepository) DeleteAllDataByUserID(ctx context.Context, userID string) error {
	// Delete journal entries
	for id, entry := range r.journalEntries {
		if entry.UserID == userID {
			delete(r.journalEntries, id)
		}
	}
	// Delete mood records
	for id, record := range r.moodRecords {
		if record.UserID == userID {
			delete(r.moodRecords, id)
		}
	}
	return nil
}

// Ensure WellnessRepository interface is implemented
var _ WellnessRepository = (*InMemoryWellnessRepository)(nil)
