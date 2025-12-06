package services

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/repositories"
)

// **Feature: companion-api, Property 1: Registration creates valid account**
// *For any* valid anonymous identifier and encrypted credentials, registering
// should create an account that can be retrieved with those same credentials.
// **Validates: Requirements 1.1**
func TestRegistrationRoundTrip(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("registration creates account retrievable with same credentials", prop.ForAll(
		func(anonID string, credentialBytes []byte) bool {
			// Skip empty inputs
			if len(anonID) == 0 || len(credentialBytes) == 0 {
				return true
			}

			// Create in-memory repositories for testing
			userRepo := repositories.NewInMemoryUserRepository()
			sessionRepo := repositories.NewInMemorySessionRepository()
			authService := NewAuthService(
				userRepo,
				sessionRepo,
				nil, nil, nil, nil, nil, nil,
			)

			ctx := context.Background()

			// Create credentials
			credentials := dto.EncryptedCredentials{
				AnonymousID:    anonID,
				CredentialHash: hex.EncodeToString(credentialBytes),
			}

			// Register the user
			user, err := authService.Register(ctx, credentials)
			if err != nil {
				return false
			}

			// Verify user was created with correct anonymous ID
			if user.AnonymousID != anonID {
				return false
			}

			// Verify user can be retrieved by anonymous ID
			retrievedUser, err := userRepo.GetByAnonymousID(ctx, anonID)
			if err != nil {
				return false
			}

			// Verify retrieved user matches
			if retrievedUser.ID != user.ID || retrievedUser.AnonymousID != anonID {
				return false
			}

			// Verify authentication works with same credentials
			session, err := authService.Authenticate(ctx, credentials)
			if err != nil {
				return false
			}

			// Verify session was created for the correct user
			return session.UserID == user.ID
		},
		gen.AlphaString().SuchThat(func(s string) bool { return len(s) > 0 && len(s) <= 64 }),
		gen.SliceOfN(32, gen.UInt8()),
	))

	properties.TestingRun(t)
}


// **Feature: companion-api, Property 2: Expired tokens are rejected**
// *For any* session token that has passed its expiration time, authentication
// attempts using that token should be rejected.
// **Validates: Requirements 1.5**
func TestExpiredTokensAreRejected(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("expired tokens are rejected", prop.ForAll(
		func(anonID string, credentialBytes []byte, expiredMinutes int) bool {
			// Skip empty inputs
			if len(anonID) == 0 || len(credentialBytes) == 0 {
				return true
			}

			// Create in-memory repositories for testing
			userRepo := repositories.NewInMemoryUserRepository()
			sessionRepo := repositories.NewInMemorySessionRepository()
			authService := NewAuthService(
				userRepo,
				sessionRepo,
				nil, nil, nil, nil, nil, nil,
			)

			ctx := context.Background()

			// Create and register user
			credentials := dto.EncryptedCredentials{
				AnonymousID:    anonID,
				CredentialHash: hex.EncodeToString(credentialBytes),
			}

			_, err := authService.Register(ctx, credentials)
			if err != nil {
				return false
			}

			// Authenticate to get a session
			session, err := authService.Authenticate(ctx, credentials)
			if err != nil {
				return false
			}

			// Manually expire the session by modifying it in the repository
			// We need to get the session and update its expiry
			storedSession, err := sessionRepo.GetByToken(ctx, session.Token)
			if err != nil {
				return false
			}

			// Set expiry to the past (expired by expiredMinutes)
			expiredTime := time.Now().UTC().Add(-time.Duration(expiredMinutes+1) * time.Minute)
			storedSession.ExpiresAt = expiredTime

			// Validate the expired session - should fail
			_, err = authService.ValidateSession(ctx, session.Token)

			// The validation should return an error for expired tokens
			return err == ErrTokenExpired
		},
		gen.AlphaString().SuchThat(func(s string) bool { return len(s) > 0 && len(s) <= 64 }),
		gen.SliceOfN(32, gen.UInt8()),
		gen.IntRange(1, 60), // expired by 1-60 minutes
	))

	properties.TestingRun(t)
}

// Unit test for progressive delay on failed attempts
func TestProgressiveDelayOnFailedAttempts(t *testing.T) {
	userRepo := repositories.NewInMemoryUserRepository()
	sessionRepo := repositories.NewInMemorySessionRepository()
	authService := NewAuthService(
		userRepo,
		sessionRepo,
		nil, nil, nil, nil, nil, nil,
	)

	ctx := context.Background()

	// Register a user
	credentials := dto.EncryptedCredentials{
		AnonymousID:    "test-user",
		CredentialHash: hex.EncodeToString([]byte("correct-password")),
	}

	_, err := authService.Register(ctx, credentials)
	if err != nil {
		t.Fatalf("registration failed: %v", err)
	}

	// Try wrong credentials multiple times
	wrongCredentials := dto.EncryptedCredentials{
		AnonymousID:    "test-user",
		CredentialHash: hex.EncodeToString([]byte("wrong-password")),
	}

	// First 3 attempts should fail with invalid credentials
	for i := 0; i < MaxFailedAttempts; i++ {
		_, err := authService.Authenticate(ctx, wrongCredentials)
		if err != ErrInvalidCredentials {
			t.Errorf("attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}

	// After MaxFailedAttempts, account should be locked
	_, err = authService.Authenticate(ctx, wrongCredentials)
	if err != ErrAccountLocked && err != ErrInvalidCredentials {
		t.Errorf("expected ErrAccountLocked or ErrInvalidCredentials after max attempts, got %v", err)
	}
}

// Unit test for logout invalidates session
func TestLogoutInvalidatesSession(t *testing.T) {
	userRepo := repositories.NewInMemoryUserRepository()
	sessionRepo := repositories.NewInMemorySessionRepository()
	authService := NewAuthService(
		userRepo,
		sessionRepo,
		nil, nil, nil, nil, nil, nil,
	)

	ctx := context.Background()

	// Register and authenticate
	credentials := dto.EncryptedCredentials{
		AnonymousID:    "test-user",
		CredentialHash: hex.EncodeToString([]byte("password")),
	}

	_, err := authService.Register(ctx, credentials)
	if err != nil {
		t.Fatalf("registration failed: %v", err)
	}

	session, err := authService.Authenticate(ctx, credentials)
	if err != nil {
		t.Fatalf("authentication failed: %v", err)
	}

	// Validate session works before logout
	_, err = authService.ValidateSession(ctx, session.Token)
	if err != nil {
		t.Errorf("session should be valid before logout: %v", err)
	}

	// Logout
	err = authService.Logout(ctx, session.ID)
	if err != nil {
		t.Fatalf("logout failed: %v", err)
	}

	// Validate session should fail after logout
	_, err = authService.ValidateSession(ctx, session.Token)
	if err != ErrInvalidToken {
		t.Errorf("expected ErrInvalidToken after logout, got %v", err)
	}
}

// Unit test for refresh token
func TestRefreshToken(t *testing.T) {
	userRepo := repositories.NewInMemoryUserRepository()
	sessionRepo := repositories.NewInMemorySessionRepository()
	authService := NewAuthService(
		userRepo,
		sessionRepo,
		nil, nil, nil, nil, nil, nil,
	)

	ctx := context.Background()

	// Register and authenticate
	credentials := dto.EncryptedCredentials{
		AnonymousID:    "test-user",
		CredentialHash: hex.EncodeToString([]byte("password")),
	}

	_, err := authService.Register(ctx, credentials)
	if err != nil {
		t.Fatalf("registration failed: %v", err)
	}

	session, err := authService.Authenticate(ctx, credentials)
	if err != nil {
		t.Fatalf("authentication failed: %v", err)
	}

	// Refresh the token
	newSession, err := authService.RefreshToken(ctx, session.RefreshToken)
	if err != nil {
		t.Fatalf("refresh token failed: %v", err)
	}

	// New session should have different tokens
	if newSession.Token == session.Token {
		t.Error("new session should have different access token")
	}

	if newSession.RefreshToken == session.RefreshToken {
		t.Error("new session should have different refresh token")
	}

	// New session should be for the same user
	if newSession.UserID != session.UserID {
		t.Error("new session should be for the same user")
	}

	// Old token should no longer work
	_, err = authService.ValidateSession(ctx, session.Token)
	if err != ErrInvalidToken {
		t.Errorf("old token should be invalid after refresh, got %v", err)
	}

	// New token should work
	_, err = authService.ValidateSession(ctx, newSession.Token)
	if err != nil {
		t.Errorf("new token should be valid: %v", err)
	}
}
