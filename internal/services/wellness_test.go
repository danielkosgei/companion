// Package services contains wellness tests for the Companion API.
package services

import (
	"context"
	"testing"
	"time"


	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
	"github.com/thenewkenya/companion/internal/dto"
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestGroundingExercisesHaveRequiredFields tests Property 31: Grounding exercises have required fields.
// All grounding exercises returned must have a valid ID, Name, Description, and Duration.
// Validates: Requirements 8.1
func TestGroundingExercisesHaveRequiredFields(t *testing.T) {
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	wellnessService := NewWellnessService(wellnessRepo, resourceRepo)

	ctx := context.Background()

	// Seed some exercises
	wellnessRepo.AddGroundingExercise(ctx, models.GroundingExercise{
		ID:          "ex-1",
		Name:        "5-4-3-2-1",
		Description: "Identify 5 things you see...",
		Duration:    300,
		Steps:       []string{"Step 1", "Step 2"},
	})
	wellnessRepo.AddGroundingExercise(ctx, models.GroundingExercise{
		ID:          "ex-2",
		Name:        "Box Breathing",
		Description: "Breathe in for 4...",
		Duration:    120,
		Steps:       []string{"Inhale", "Hold", "Exhale", "Hold"},
	})

	exercises, err := wellnessService.GetGroundingExercises(ctx)
	if err != nil {
		t.Fatalf("GetGroundingExercises failed: %v", err)
	}

	if len(exercises) != 2 {
		t.Errorf("Expected 2 exercises, got %d", len(exercises))
	}

	for _, ex := range exercises {
		if ex.ID == "" {
			t.Error("Exercise ID is required")
		}
		if ex.Name == "" {
			t.Error("Exercise Name is required")
		}
		if ex.Description == "" {
			t.Error("Exercise Description is required")
		}
		if ex.Duration <= 0 {
			t.Error("Exercise Duration must be positive")
		}
	}
}

// TestJournalEntriesAreUserIsolated tests Property 32: Journal entries are user-isolated.
// Users should only see their own journal entries.
// Validates: Requirements 8.2
func TestJournalEntriesAreUserIsolated(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("journal entries are user isolated", prop.ForAll(
		func(user1ID, user2ID string) bool {
			// Ensure distinct user IDs
			if user1ID == user2ID || user1ID == "" || user2ID == "" {
				return true // Skip invalid cases
			}

			wellnessRepo := repositories.NewInMemoryWellnessRepository()
			resourceRepo := repositories.NewInMemoryResourceRepository()
			wellnessService := NewWellnessService(wellnessRepo, resourceRepo)
			ctx := context.Background()

			// User 1 creates an entry
			req1 := dto.CreateJournalEntryRequest{EncryptedContent: []byte("user1-content")}
			_, err := wellnessService.CreateJournalEntry(ctx, user1ID, req1)
			if err != nil {
				return false
			}

			// User 2 creates an entry
			req2 := dto.CreateJournalEntryRequest{EncryptedContent: []byte("user2-content")}
			_, err = wellnessService.CreateJournalEntry(ctx, user2ID, req2)
			if err != nil {
				return false
			}

			// User 1 gets entries
			entries1, err := wellnessService.GetJournalEntries(ctx, user1ID)
			if err != nil {
				return false
			}

			// Verify User 1 only sees their entry
			if len(entries1) != 1 {
				return false
			}
			if string(entries1[0].EncryptedContent) != "user1-content" {
				return false
			}

			// User 2 gets entries
			entries2, err := wellnessService.GetJournalEntries(ctx, user2ID)
			if err != nil {
				return false
			}

			// Verify User 2 only sees their entry
			if len(entries2) != 1 {
				return false
			}
			if string(entries2[0].EncryptedContent) != "user2-content" {
				return false
			}

			return true
		},
		gen.AlphaString(),
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestRecordMood records a mood safely
func TestRecordMood(t *testing.T) {
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	wellnessService := NewWellnessService(wellnessRepo, resourceRepo)
	ctx := context.Background()
	userID := "test-user"

	// Valid mood
	req := dto.RecordMoodRequest{Mood: 3, Notes: "Average"}
	record, err := wellnessService.RecordMood(ctx, userID, req)
	if err != nil {
		t.Fatalf("RecordMood failed: %v", err)
	}
	if record.Mood != 3 {
		t.Errorf("Expected mood 3, got %d", record.Mood)
	}

	// Invalid mood (low)
	reqLow := dto.RecordMoodRequest{Mood: 0}
	_, err = wellnessService.RecordMood(ctx, userID, reqLow)
	if err == nil {
		t.Error("Expected error for mood < 1")
	}

	// Invalid mood (high)
	reqHigh := dto.RecordMoodRequest{Mood: 6}
	_, err = wellnessService.RecordMood(ctx, userID, reqHigh)
	if err == nil {
		t.Error("Expected error for mood > 5")
	}
}

// TestActivatePanicMode returns emergency resources
func TestActivatePanicMode(t *testing.T) {
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	wellnessService := NewWellnessService(wellnessRepo, resourceRepo)
	ctx := context.Background()

	// Seed data
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "emergency-1",
		Name:        "911",
		IsEmergency: true,
		Active:      true,
	})
	wellnessRepo.AddGroundingExercise(ctx, models.GroundingExercise{
		ID:   "ex-1",
		Name: "Breathe",
	})

	response, err := wellnessService.ActivatePanicMode(ctx, &models.Location{})
	if err != nil {
		t.Fatalf("ActivatePanicMode failed: %v", err)
	}

	if len(response.CrisisResources) != 1 {
		t.Errorf("Expected 1 crisis resource, got %d", len(response.CrisisResources))
	}
	if len(response.GroundingExercises) != 1 {
		t.Errorf("Expected 1 grounding exercise, got %d", len(response.GroundingExercises))
	}
}

// TestMoodRecordsHaveTimestamps tests Property 33: Mood records have timestamps.
// All created mood records must have a non-zero timestamp.
// Validates: Requirements 8.3
func TestMoodRecordsHaveTimestamps(t *testing.T) {
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	wellnessService := NewWellnessService(wellnessRepo, resourceRepo)
	ctx := context.Background()
	userID := "test-user"

	req := dto.RecordMoodRequest{Mood: 3}
	record, err := wellnessService.RecordMood(ctx, userID, req)
	if err != nil {
		t.Fatalf("RecordMood failed: %v", err)
	}

	if record.CreatedAt.IsZero() {
		t.Error("Mood record must have a timestamp")
	}

	// Verify timestamp is recent (within last minute)
	if time.Since(record.CreatedAt) > time.Minute {
		t.Error("Mood record timestamp should be recent")
	}
}

// TestMoodHistoryRespectsDateRange tests Property 34: Mood history respects date range.
// GetMoodHistory should only return records within the specified range (implied default 30 days).
// Validates: Requirements 8.4
func TestMoodHistoryRespectsDateRange(t *testing.T) {
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	// Manually seed repo to control timestamps
	ctx := context.Background()
	userID := "test-user"

	// Old record (> 30 days)
	oldRecord := &models.MoodRecord{
		ID:        "old",
		UserID:    userID,
		Mood:      3,
		CreatedAt: time.Now().UTC().AddDate(0, 0, -31),
	}
	wellnessRepo.CreateMoodRecord(ctx, oldRecord)

	// Recent record (< 30 days)
	newRecord := &models.MoodRecord{
		ID:        "new",
		UserID:    userID,
		Mood:      4,
		CreatedAt: time.Now().UTC(),
	}
	wellnessRepo.CreateMoodRecord(ctx, newRecord)

	// Use service to get history (default 30 days)
	wellnessService := NewWellnessService(wellnessRepo, resourceRepo)
	history, err := wellnessService.GetMoodHistory(ctx, userID)
	if err != nil {
		t.Fatalf("GetMoodHistory failed: %v", err)
	}

	// Should only contain the new record
	if len(history) != 1 {
		t.Errorf("Expected 1 record, got %d", len(history))
	}
	if history[0].ID != "new" {
		t.Error("History should contain the new record")
	}
}
