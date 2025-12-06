// Package repositories contains data access logic for the Companion API.
package repositories

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/thenewkenya/companion/internal/models"
)

var (
	ErrUserNotFound    = errors.New("user not found")
	ErrSessionNotFound = errors.New("session not found")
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
