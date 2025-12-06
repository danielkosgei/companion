// Package services contains business logic for the Companion API.
package services

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"

	"github.com/thenewkenya/companion/internal/crypto"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountLocked      = errors.New("account is locked")
	ErrTokenExpired       = errors.New("token has expired")
	ErrInvalidToken       = errors.New("invalid token")
)

// Session token configuration
const (
	AccessTokenDuration  = 15 * time.Minute
	RefreshTokenDuration = 7 * 24 * time.Hour
	MaxFailedAttempts    = 3
)

// AuthService defines the interface for authentication operations.
type AuthService interface {
	Register(ctx context.Context, credentials dto.EncryptedCredentials) (*models.User, error)
	Authenticate(ctx context.Context, credentials dto.EncryptedCredentials) (*models.Session, error)
	Logout(ctx context.Context, sessionID string) error
	DeleteAccount(ctx context.Context, userID string) error
	RefreshToken(ctx context.Context, refreshToken string) (*models.Session, error)
	ValidateSession(ctx context.Context, token string) (*models.User, error)
}

// DefaultAuthService implements AuthService.
type DefaultAuthService struct {
	userRepo    repositories.UserRepository
	sessionRepo repositories.SessionRepository
}

// NewAuthService creates a new DefaultAuthService.
func NewAuthService(userRepo repositories.UserRepository, sessionRepo repositories.SessionRepository) *DefaultAuthService {
	return &DefaultAuthService{
		userRepo:    userRepo,
		sessionRepo: sessionRepo,
	}
}


// Register creates a new anonymous user account.
// Requirements: 1.1 - Creates account using only anonymous identifier and encrypted credentials.
func (s *DefaultAuthService) Register(ctx context.Context, credentials dto.EncryptedCredentials) (*models.User, error) {
	// Generate unique internal ID
	userID, err := crypto.GenerateAnonymousID()
	if err != nil {
		return nil, err
	}

	// Generate salt for credential hashing
	salt, err := crypto.GenerateSalt()
	if err != nil {
		return nil, err
	}

	// Generate salt for encryption key derivation
	encryptionKeySalt, err := crypto.GenerateSalt()
	if err != nil {
		return nil, err
	}

	// Decode the credential hash from hex
	credentialHashBytes, err := hex.DecodeString(credentials.CredentialHash)
	if err != nil {
		return nil, err
	}

	// Hash the credentials with the salt for storage
	storedHash := crypto.DeriveKey(credentialHashBytes, salt)

	now := time.Now().UTC()
	user := &models.User{
		ID:                userID,
		AnonymousID:       credentials.AnonymousID,
		CredentialHash:    storedHash,
		Salt:              salt,
		EncryptionKeySalt: encryptionKeySalt,
		CreatedAt:         now,
		LastLoginAt:       now,
		FailedAttempts:    0,
		LockedUntil:       nil,
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, err
	}

	return user, nil
}

// Authenticate verifies credentials and creates a session.
// Requirements: 1.2, 1.4 - Issues secure session token, implements progressive delay.
func (s *DefaultAuthService) Authenticate(ctx context.Context, credentials dto.EncryptedCredentials) (*models.Session, error) {
	// Find user by anonymous ID
	user, err := s.userRepo.GetByAnonymousID(ctx, credentials.AnonymousID)
	if err != nil {
		if errors.Is(err, repositories.ErrUserNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	// Check if account is locked
	if user.LockedUntil != nil && time.Now().UTC().Before(*user.LockedUntil) {
		return nil, ErrAccountLocked
	}

	// Decode the credential hash from hex
	credentialHashBytes, err := hex.DecodeString(credentials.CredentialHash)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	// Verify credentials
	computedHash := crypto.DeriveKey(credentialHashBytes, user.Salt)
	if subtle.ConstantTimeCompare(computedHash, user.CredentialHash) != 1 {
		// Increment failed attempts and potentially lock account
		newAttempts := user.FailedAttempts + 1
		var lockedUntil *time.Time

		if newAttempts >= MaxFailedAttempts {
			// Progressive delay: 2^(attempts-3) seconds, starting at 1 second
			delay := time.Duration(1<<(newAttempts-MaxFailedAttempts)) * time.Second
			lockTime := time.Now().UTC().Add(delay)
			lockedUntil = &lockTime
		}

		s.userRepo.UpdateFailedAttempts(ctx, user.ID, newAttempts, lockedUntil)
		return nil, ErrInvalidCredentials
	}

	// Reset failed attempts on successful login
	if user.FailedAttempts > 0 {
		s.userRepo.UpdateFailedAttempts(ctx, user.ID, 0, nil)
	}

	// Update last login
	s.userRepo.UpdateLastLogin(ctx, user.ID)

	// Create session
	session, err := s.createSession(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	return session, nil
}

// createSession generates a new session with access and refresh tokens.
func (s *DefaultAuthService) createSession(ctx context.Context, userID string) (*models.Session, error) {
	sessionID, err := crypto.GenerateAnonymousID()
	if err != nil {
		return nil, err
	}

	accessToken, err := crypto.GenerateAnonymousID()
	if err != nil {
		return nil, err
	}

	refreshToken, err := crypto.GenerateAnonymousID()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	session := &models.Session{
		ID:           sessionID,
		UserID:       userID,
		Token:        accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    now.Add(AccessTokenDuration),
		CreatedAt:    now,
	}

	if err := s.sessionRepo.Create(ctx, session); err != nil {
		return nil, err
	}

	return session, nil
}

// Logout invalidates a session.
func (s *DefaultAuthService) Logout(ctx context.Context, sessionID string) error {
	return s.sessionRepo.Delete(ctx, sessionID)
}

// DeleteAccount permanently removes a user and all associated data.
// Requirements: 1.3 - Permanently removes all associated data.
func (s *DefaultAuthService) DeleteAccount(ctx context.Context, userID string) error {
	// Delete all sessions first
	if err := s.sessionRepo.DeleteByUserID(ctx, userID); err != nil {
		return err
	}

	// Delete the user
	return s.userRepo.Delete(ctx, userID)
}

// RefreshToken creates a new session using a valid refresh token.
// Requirements: 1.5 - Handles token refresh.
func (s *DefaultAuthService) RefreshToken(ctx context.Context, refreshToken string) (*models.Session, error) {
	// Find session by refresh token
	oldSession, err := s.sessionRepo.GetByRefreshToken(ctx, refreshToken)
	if err != nil {
		if errors.Is(err, repositories.ErrSessionNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}

	// Check if refresh token is still valid (within refresh token duration from creation)
	refreshExpiry := oldSession.CreatedAt.Add(RefreshTokenDuration)
	if time.Now().UTC().After(refreshExpiry) {
		// Delete the expired session
		s.sessionRepo.Delete(ctx, oldSession.ID)
		return nil, ErrTokenExpired
	}

	// Delete old session
	if err := s.sessionRepo.Delete(ctx, oldSession.ID); err != nil {
		return nil, err
	}

	// Create new session
	return s.createSession(ctx, oldSession.UserID)
}

// ValidateSession verifies a session token and returns the associated user.
// Requirements: 1.5 - Requires re-authentication when token expires.
func (s *DefaultAuthService) ValidateSession(ctx context.Context, token string) (*models.User, error) {
	// Find session by token
	session, err := s.sessionRepo.GetByToken(ctx, token)
	if err != nil {
		if errors.Is(err, repositories.ErrSessionNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}

	// Check if token has expired
	if time.Now().UTC().After(session.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	// Get the user
	user, err := s.userRepo.GetByID(ctx, session.UserID)
	if err != nil {
		return nil, err
	}

	return user, nil
}

// Ensure interface is implemented
var _ AuthService = (*DefaultAuthService)(nil)
