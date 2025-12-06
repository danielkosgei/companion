// Package services contains support tests for the Companion API.
package services

import (
	"context"
	"fmt"
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestGroupJoinAssignsAnonymousName tests Property 17: Group join assigns anonymous name.
// For any user joining a support group, the resulting membership should include
// an anonymous display name that differs from the user's actual ID.
// Validates: Requirements 5.1
func TestGroupJoinAssignsAnonymousName(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("group join assigns anonymous display name", prop.ForAll(
		func(userID string) bool {
			if len(userID) == 0 {
				userID = "test-user"
			}

			groupRepo := repositories.NewInMemoryGroupRepository()
			chatRepo := repositories.NewInMemoryChatRepository()
			supportService := NewSupportService(groupRepo, chatRepo)

			ctx := context.Background()

			// Create a group first
			group := &models.SupportGroup{
				ID:          "group-123",
				Name:        "Test Group",
				Description: "A test support group",
			}
			groupRepo.Create(ctx, group)

			// Join the group
			membership, err := supportService.JoinGroup(ctx, userID, group.ID)
			if err != nil {
				return false
			}

			// Display name should be different from userID
			if membership.DisplayName == userID {
				return false
			}

			// Display name should not be empty
			if membership.DisplayName == "" {
				return false
			}

			// Display name should start with "Member_"
			if len(membership.DisplayName) < 7 || membership.DisplayName[:7] != "Member_" {
				return false
			}

			return true
		},
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestMessagesAreStoredEncrypted tests Property 18: Messages are stored encrypted.
// For any message sent in a support group, the stored message should contain
// encrypted content (content passed through is stored as-is, assumed encrypted client-side).
// Validates: Requirements 5.2
func TestMessagesAreStoredEncrypted(t *testing.T) {
	groupRepo := repositories.NewInMemoryGroupRepository()
	chatRepo := repositories.NewInMemoryChatRepository()
	supportService := NewSupportService(groupRepo, chatRepo)

	ctx := context.Background()
	userID := "test-user"
	groupID := "group-123"

	// Create group and join
	group := &models.SupportGroup{ID: groupID, Name: "Test Group"}
	groupRepo.Create(ctx, group)
	supportService.JoinGroup(ctx, userID, groupID)

	// Send an "encrypted" message (simulated encrypted content)
	encryptedContent := []byte("encrypted-message-content-xyz123")
	message, err := supportService.SendMessage(ctx, userID, groupID, dto.SendMessageRequest{
		EncryptedContent: encryptedContent,
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	// Verify the stored content matches what was sent (stored encrypted)
	if string(message.EncryptedContent) != string(encryptedContent) {
		t.Error("Stored content should match encrypted content sent")
	}

	// Retrieve messages and verify
	messages, err := supportService.GetMessages(ctx, userID, groupID, repositories.Pagination{Page: 1, PageSize: 100})
	if err != nil {
		t.Fatalf("GetMessages failed: %v", err)
	}

	if len(messages) != 1 {
		t.Errorf("Expected 1 message, got %d", len(messages))
	}

	if string(messages[0].EncryptedContent) != string(encryptedContent) {
		t.Error("Retrieved content should match encrypted content")
	}
}

// TestGroupLeaveRemovesMembership tests Property 20: Group leave removes membership.
// For any user who leaves a support group, they should no longer be able to
// access group messages or send new messages.
// Validates: Requirements 5.4
func TestGroupLeaveRemovesMembership(t *testing.T) {
	groupRepo := repositories.NewInMemoryGroupRepository()
	chatRepo := repositories.NewInMemoryChatRepository()
	supportService := NewSupportService(groupRepo, chatRepo)

	ctx := context.Background()
	userID := "test-user"
	groupID := "group-123"

	// Create group
	group := &models.SupportGroup{ID: groupID, Name: "Test Group"}
	groupRepo.Create(ctx, group)

	// Join the group
	_, err := supportService.JoinGroup(ctx, userID, groupID)
	if err != nil {
		t.Fatalf("JoinGroup failed: %v", err)
	}

	// Verify user is a member
	isMember, _ := groupRepo.IsMember(ctx, groupID, userID)
	if !isMember {
		t.Error("User should be a member after joining")
	}

	// Leave the group
	err = supportService.LeaveGroup(ctx, userID, groupID)
	if err != nil {
		t.Fatalf("LeaveGroup failed: %v", err)
	}

	// Verify user is no longer a member
	isMember, _ = groupRepo.IsMember(ctx, groupID, userID)
	if isMember {
		t.Error("User should not be a member after leaving")
	}

	// Trying to send a message should fail
	_, err = supportService.SendMessage(ctx, userID, groupID, dto.SendMessageRequest{
		EncryptedContent: []byte("test"),
	})
	if err == nil {
		t.Error("Sending message after leaving should fail")
	}

	// Trying to get messages should fail
	_, err = supportService.GetMessages(ctx, userID, groupID, repositories.Pagination{Page: 1, PageSize: 100})
	if err == nil {
		t.Error("Getting messages after leaving should fail")
	}
}

// TestBlockingPreventsCommunication tests Property 21: Blocking prevents communication.
// For any blocked user, their messages should not be visible to the blocker.
// Validates: Requirements 5.5
func TestBlockingPreventsCommunication(t *testing.T) {
	groupRepo := repositories.NewInMemoryGroupRepository()
	chatRepo := repositories.NewInMemoryChatRepository()
	supportService := NewSupportService(groupRepo, chatRepo)

	ctx := context.Background()
	user1ID := "user-1"
	user2ID := "user-2" // Will be blocked
	groupID := "group-123"

	// Create group
	group := &models.SupportGroup{ID: groupID, Name: "Test Group"}
	groupRepo.Create(ctx, group)

	// Both users join
	supportService.JoinGroup(ctx, user1ID, groupID)
	supportService.JoinGroup(ctx, user2ID, groupID)

	// User2 sends a message
	supportService.SendMessage(ctx, user2ID, groupID, dto.SendMessageRequest{
		EncryptedContent: []byte("message from user2"),
	})

	// User1 can see the message before blocking
	messages, _ := supportService.GetMessages(ctx, user1ID, groupID, repositories.Pagination{Page: 1, PageSize: 100})
	if len(messages) != 1 {
		t.Errorf("User1 should see 1 message before blocking, got %d", len(messages))
	}

	// User1 blocks User2
	err := supportService.BlockUser(ctx, user1ID, user2ID)
	if err != nil {
		t.Fatalf("BlockUser failed: %v", err)
	}

	// Verify block is in effect
	isBlocked, _ := supportService.IsBlocked(ctx, user1ID, user2ID)
	if !isBlocked {
		t.Error("User2 should be blocked by User1")
	}

	// User2 sends another message
	supportService.SendMessage(ctx, user2ID, groupID, dto.SendMessageRequest{
		EncryptedContent: []byte("another message from user2"),
	})

	// User1 should not see any messages from user2
	messages, _ = supportService.GetMessages(ctx, user1ID, groupID, repositories.Pagination{Page: 1, PageSize: 100})
	if len(messages) != 0 {
		t.Errorf("User1 should see 0 messages after blocking, got %d", len(messages))
	}

	// User2 can still see their own messages
	messages, _ = supportService.GetMessages(ctx, user2ID, groupID, repositories.Pagination{Page: 1, PageSize: 100})
	if len(messages) != 2 {
		t.Errorf("User2 should see 2 messages, got %d", len(messages))
	}
}

// TestAnonymousDisplayNamesAreUnique tests that different users get different display names.
func TestAnonymousDisplayNamesAreUnique(t *testing.T) {
	groupRepo := repositories.NewInMemoryGroupRepository()
	chatRepo := repositories.NewInMemoryChatRepository()
	supportService := NewSupportService(groupRepo, chatRepo)

	ctx := context.Background()
	groupID := "group-123"

	// Create group
	group := &models.SupportGroup{ID: groupID, Name: "Test Group"}
	groupRepo.Create(ctx, group)

	// Multiple users join
	displayNames := make(map[string]bool)
	for i := 0; i < 10; i++ {
		userID := fmt.Sprintf("user-%d", i)
		membership, err := supportService.JoinGroup(ctx, userID, groupID)
		if err != nil {
			t.Fatalf("JoinGroup failed: %v", err)
		}
		if displayNames[membership.DisplayName] {
			t.Errorf("Duplicate display name: %s", membership.DisplayName)
		}
		displayNames[membership.DisplayName] = true
	}
}
