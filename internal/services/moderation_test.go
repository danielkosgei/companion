// Package services contains business logic tests for the Companion API.
package services

import (
	"context"
	"strings"
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestFlaggedContentNotPubliclyVisible tests Property 36: Flagged content not publicly visible.
// Any content flagged as PII or priority should not appear in public lists until approved.
// Validates: Requirements 9.2
func TestFlaggedContentNotPubliclyVisible(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("flagged content is not publicly visible", prop.ForAll(
		func(content string) bool {
			// Ensure content triggers flag (e.g. email)
			if !strings.Contains(content, "@") {
				content = content + " abuse@example.com"
			}

			storyRepo := repositories.NewInMemoryStoryRepository()
			moderationService := NewModerationService(storyRepo)
			storyService := NewStoryService(storyRepo, moderationService)

			ctx := context.Background()
			userID := "test-user"

			// Create story
			story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
				Content:    content,
				Visibility: models.VisibilityPublic,
			})
			if err != nil {
				return false
			}

			// Verify status is not approved (should be pending or priority)
			if story.Status == models.StatusApproved {
				return false
			}

			// Verify not in public list
			publicStories, err := storyService.ListPublic(ctx, repositories.Pagination{Page: 1, PageSize: 100})
			if err != nil {
				return false
			}

			for _, s := range publicStories {
				if s.ID == story.ID {
					// Should not be visible
					return false
				}
			}

			return true
		},
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestApprovalMakesContentVisible tests Property 37: Approval makes content visible.
// Once pending/flagged content is approved, it should become visible in public lists.
// Validates: Requirements 9.3
func TestApprovalMakesContentVisible(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	storyService := NewStoryService(storyRepo, moderationService)

	ctx := context.Background()
	userID := "test-user"

	// Create pending story
	story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "safe content but pending",
		Visibility: models.VisibilityPublic,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Verify initially not visible
	publicStories, _ := storyService.ListPublic(ctx, repositories.Pagination{Page: 1, PageSize: 100})
	for _, s := range publicStories {
		if s.ID == story.ID {
			t.Fatal("Story should not be visible yet")
		}
	}

	// Approve
	err = moderationService.Approve(ctx, story.ID)
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	// Verify now visible
	publicStories, _ = storyService.ListPublic(ctx, repositories.Pagination{Page: 1, PageSize: 100})
	found := false
	for _, s := range publicStories {
		if s.ID == story.ID {
			found = true
			if s.Status != models.StatusApproved {
				t.Errorf("Story status should be approved, got %s", s.Status)
			}
			break
		}
	}

	if !found {
		t.Error("Story should be visible after approval")
	}
}

// TestRejectionUpdatesStatus tests Property 38: Rejection updates status.
// Rejecting content should update its status to Rejected and keep it hidden.
// Validates: Requirements 9.4
func TestRejectionUpdatesStatus(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	storyService := NewStoryService(storyRepo, moderationService)

	ctx := context.Background()
	userID := "test-user"

	// Create pending story
	story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "content to reject",
		Visibility: models.VisibilityPublic,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Reject
	err = moderationService.Reject(ctx, story.ID, "violation")
	if err != nil {
		t.Fatalf("Reject failed: %v", err)
	}

	// Verify status
	updatedStory, err := storyRepo.GetByID(ctx, story.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}

	if updatedStory.Status != models.StatusRejected {
		t.Errorf("Expected status Rejected, got %s", updatedStory.Status)
	}

	// Verify not visible
	publicStories, _ := storyService.ListPublic(ctx, repositories.Pagination{Page: 1, PageSize: 100})
	for _, s := range publicStories {
		if s.ID == story.ID {
			t.Error("Rejected story should not be visible")
		}
	}
}

// TestAutomatedScanningTrigger tests that content scanning correctly identifies threats.
func TestAutomatedScanningTrigger(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	
	ctx := context.Background()

	// Threat
	status, _ := moderationService.ScanContent(ctx, "I want to kill someone")
	if status != models.StatusPriority {
		t.Errorf("Expected Priority status for threat, got %s", status)
	}

	// PII
	status, _ = moderationService.ScanContent(ctx, "My email is test@example.com")
	if status != models.StatusPending {
		t.Errorf("Expected Pending status for PII, got %s", status)
	}

	// Safe
	status, _ = moderationService.ScanContent(ctx, "Hello world")
	if status != models.StatusPending {
		t.Errorf("Expected Pending status for new content (default), got %s", status)
	}
}
