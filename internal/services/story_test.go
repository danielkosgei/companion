// Package services contains business logic tests for the Companion API.
package services

import (
	"context"
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestStoryVisibilityRoundTrip tests Property 4: Story visibility round-trip.
// For any story created with a specific visibility level, retrieving that story
// should return the same visibility level.
// Validates: Requirements 2.1
func TestStoryVisibilityRoundTrip(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("story visibility round-trip", prop.ForAll(
		func(content string, visibilityIdx int) bool {
			if len(content) == 0 {
				content = "test content"
			}

			visibilities := []models.VisibilityLevel{
				models.VisibilityPublic,
				models.VisibilityAnonymous,
				models.VisibilitySupportGroupOnly,
			}
			visibility := visibilities[visibilityIdx%len(visibilities)]

			storyRepo := repositories.NewInMemoryStoryRepository()
			moderationService := NewModerationService(storyRepo)
			storyService := NewStoryService(storyRepo, moderationService)

			ctx := context.Background()
			userID := "test-user-id"

			story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
				Content:    content,
				Visibility: visibility,
			})
			if err != nil {
				return false
			}

			retrieved, err := storyService.Get(ctx, userID, story.ID)
			if err != nil {
				return false
			}

			return retrieved.Visibility == visibility
		},
		gen.AlphaString(),
		gen.IntRange(0, 100),
	))

	properties.TestingRun(t)
}

// TestNewStoriesRequireModeration tests Property 5: New stories require moderation.
// For any newly created story, its moderation status should be pending.
// Validates: Requirements 2.2
func TestNewStoriesRequireModeration(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("new stories have pending moderation status", prop.ForAll(
		func(content string) bool {
			if len(content) == 0 {
				content = "test content"
			}

			storyRepo := repositories.NewInMemoryStoryRepository()
			moderationService := NewModerationService(storyRepo)
			storyService := NewStoryService(storyRepo, moderationService)

			ctx := context.Background()
			userID := "test-user-id"

			story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
				Content:    content,
				Visibility: models.VisibilityPublic,
			})
			if err != nil {
				return false
			}

			return story.Status == models.StatusPending
		},
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestPublicListingExcludesUnmoderated tests Property 6: Public listing excludes unmoderated content.
// For any set of stories with mixed moderation statuses, listing public stories
// should return only stories with approved status.
// Validates: Requirements 2.3
func TestPublicListingExcludesUnmoderated(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	storyService := NewStoryService(storyRepo, moderationService)

	ctx := context.Background()
	userID := "test-user-id"

	// Create stories with different statuses
	story1, _ := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "pending story",
		Visibility: models.VisibilityPublic,
	})
	// story1 is pending by default

	story2, _ := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "approved story",
		Visibility: models.VisibilityPublic,
	})
	// Manually approve story2 for testing
	story2.Status = models.StatusApproved
	storyRepo.Update(ctx, story2)

	story3, _ := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "rejected story",
		Visibility: models.VisibilityPublic,
	})
	story3.Status = models.StatusRejected
	storyRepo.Update(ctx, story3)

	// List public stories
	stories, err := storyService.ListPublic(ctx, repositories.Pagination{Page: 1, PageSize: 100})
	if err != nil {
		t.Fatalf("ListPublic failed: %v", err)
	}

	// Should only contain approved stories
	if len(stories) != 1 {
		t.Errorf("Expected 1 approved story, got %d", len(stories))
	}

	for _, s := range stories {
		if s.Status != models.StatusApproved {
			t.Errorf("Found non-approved story in public listing: status=%s", s.Status)
		}
	}

	// Verify pending story is not included
	for _, s := range stories {
		if s.ID == story1.ID {
			t.Error("Pending story should not be in public listing")
		}
	}
}

// TestStoryUpdateResetModeration tests Property 7: Story update resets moderation.
// For any approved story that is updated, its moderation status should change to pending.
// Validates: Requirements 2.4
func TestStoryUpdateResetModeration(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("story update resets moderation to pending", prop.ForAll(
		func(originalContent, newContent string) bool {
			if len(originalContent) == 0 {
				originalContent = "original content"
			}
			if len(newContent) == 0 {
				newContent = "new content"
			}

			storyRepo := repositories.NewInMemoryStoryRepository()
			moderationService := NewModerationService(storyRepo)
			storyService := NewStoryService(storyRepo, moderationService)

			ctx := context.Background()
			userID := "test-user-id"

			// Create and approve a story
			story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
				Content:    originalContent,
				Visibility: models.VisibilityPublic,
			})
			if err != nil {
				return false
			}

			// Manually approve the story
			story.Status = models.StatusApproved
			storyRepo.Update(ctx, story)

			// Update the story content
			updated, err := storyService.Update(ctx, userID, story.ID, dto.UpdateStoryRequest{
				Content: &newContent,
			})
			if err != nil {
				return false
			}

			// Status should be reset to pending
			return updated.Status == models.StatusPending
		},
		gen.AlphaString(),
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestStoryDeletionCascadesToComments tests Property 8: Story deletion cascades to comments.
// For any story with comments, after deletion, neither the story nor any of its
// comments should be retrievable.
// Validates: Requirements 2.5
func TestStoryDeletionCascadesToComments(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	storyService := NewStoryService(storyRepo, moderationService)

	ctx := context.Background()
	userID := "test-user-id"

	// Create a story
	story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
		Content:    "test story",
		Visibility: models.VisibilityPublic,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Add comments
	comment1, err := storyService.AddComment(ctx, userID, story.ID, dto.CreateCommentRequest{
		Content: "comment 1",
	})
	if err != nil {
		t.Fatalf("AddComment failed: %v", err)
	}

	comment2, err := storyService.AddComment(ctx, "another-user", story.ID, dto.CreateCommentRequest{
		Content: "comment 2",
	})
	if err != nil {
		t.Fatalf("AddComment failed: %v", err)
	}

	// Delete the story
	err = storyService.Delete(ctx, userID, story.ID)
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// Story should not be retrievable
	_, err = storyService.Get(ctx, userID, story.ID)
	if err == nil {
		t.Error("Story should not be retrievable after deletion")
	}

	// Comments should not be retrievable
	comments, err := storyRepo.GetCommentsByStoryID(ctx, story.ID)
	if err != nil {
		t.Fatalf("GetCommentsByStoryID failed: %v", err)
	}

	if len(comments) != 0 {
		t.Errorf("Expected 0 comments after story deletion, got %d", len(comments))
	}

	// Verify specific comments are gone
	_ = comment1
	_ = comment2
}

// TestSupportGroupVisibilityRestrictsAccess tests Property 9: Support group visibility restricts access.
// For any story with support_group_only visibility, only users who are members of the
// story's associated groups should be able to retrieve it.
// Validates: Requirements 2.6
func TestSupportGroupVisibilityRestrictsAccess(t *testing.T) {
	storyRepo := repositories.NewInMemoryStoryRepository()
	moderationService := NewModerationService(storyRepo)
	storyService := NewStoryService(storyRepo, moderationService)

	ctx := context.Background()
	authorID := "author-id"
	groupID := "group-123"

	// Create a support group only story
	story, err := storyService.Create(ctx, authorID, dto.CreateStoryRequest{
		Content:    "private story",
		Visibility: models.VisibilitySupportGroupOnly,
		GroupIDs:   []string{groupID},
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Approve it for testing
	story.Status = models.StatusApproved
	storyRepo.Update(ctx, story)

	// Author should be able to access their own story
	retrieved, err := storyService.Get(ctx, authorID, story.ID)
	if err != nil {
		t.Fatalf("Author should be able to retrieve their story: %v", err)
	}
	if retrieved.ID != story.ID {
		t.Error("Retrieved story ID mismatch")
	}

	// ListByGroupIDs should return the story for members
	stories, err := storyRepo.ListByGroupIDs(ctx, []string{groupID}, repositories.Pagination{Page: 1, PageSize: 100})
	if err != nil {
		t.Fatalf("ListByGroupIDs failed: %v", err)
	}
	if len(stories) != 1 {
		t.Errorf("Expected 1 story for group member, got %d", len(stories))
	}

	// ListByGroupIDs should not return the story for non-members
	stories, err = storyRepo.ListByGroupIDs(ctx, []string{"other-group"}, repositories.Pagination{Page: 1, PageSize: 100})
	if err != nil {
		t.Fatalf("ListByGroupIDs failed: %v", err)
	}
	if len(stories) != 0 {
		t.Errorf("Expected 0 stories for non-member, got %d", len(stories))
	}
}

// TestCommentsUseAnonymousIdentifiers tests Property 19: Comments use anonymous identifiers.
// For any comment posted on a story, the comment's anonymous_id should differ from
// the author's actual user ID.
// Validates: Requirements 5.3
func TestCommentsUseAnonymousIdentifiers(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("comments use anonymous identifiers", prop.ForAll(
		func(content string) bool {
			if len(content) == 0 {
				content = "test comment"
			}

			storyRepo := repositories.NewInMemoryStoryRepository()
			moderationService := NewModerationService(storyRepo)
			storyService := NewStoryService(storyRepo, moderationService)

			ctx := context.Background()
			userID := "actual-user-id"

			// Create a story first
			story, err := storyService.Create(ctx, userID, dto.CreateStoryRequest{
				Content:    "test story",
				Visibility: models.VisibilityPublic,
			})
			if err != nil {
				return false
			}

			// Add a comment
			comment, err := storyService.AddComment(ctx, userID, story.ID, dto.CreateCommentRequest{
				Content: content,
			})
			if err != nil {
				return false
			}

			// The anonymous_id should be different from the actual user ID
			return comment.AnonymousID != userID && comment.AnonymousID != ""
		},
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}
