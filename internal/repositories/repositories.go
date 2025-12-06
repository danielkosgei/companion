// Package repositories contains data access logic for the Companion API.
package repositories

import (
	"context"
	"errors"
	"fmt"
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

// Ensure VaultRepository interfaces are implemented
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
