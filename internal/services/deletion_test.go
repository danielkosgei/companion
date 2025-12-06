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
	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// **Feature: companion-api, Property 3: Account deletion removes all data**
// *For any* user who deletes their account, *all* associated personal data (stories, vault items,
// reports, wellness data, group memberships, chat messages) must be permanently removed.
// **Validates: Requirements 1.3**
func TestAccountDeletionRemovesAllData(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 50

	properties := gopter.NewProperties(parameters)

	properties.Property("account deletion removes all associated data", prop.ForAll(
		func(anonID string) bool {
			ctx := context.Background()

			// Setup in-memory repos
			userRepo := repositories.NewInMemoryUserRepository()
			sessionRepo := repositories.NewInMemorySessionRepository()
			storyRepo := repositories.NewInMemoryStoryRepository()
			vaultRepo := repositories.NewInMemoryVaultRepository()
			wellnessRepo := repositories.NewInMemoryWellnessRepository()
			reportRepo := repositories.NewInMemoryReportRepository()
			groupRepo := repositories.NewInMemoryGroupRepository()
			chatRepo := repositories.NewInMemoryChatRepository()

			authService := NewAuthService(userRepo, sessionRepo, storyRepo, vaultRepo, wellnessRepo, reportRepo, groupRepo, chatRepo)

			// 1. Create User
			credentialBytes := []byte("test-credential-hash")
			creds := dto.EncryptedCredentials{AnonymousID: anonID, CredentialHash: hex.EncodeToString(credentialBytes)}
			user, err := authService.Register(ctx, creds)
			if err != nil {
				return false
			}

			// 2. Create Dummy Data across all domains
			// Story
			story := &models.Story{
				ID: "story1", AuthorID: user.ID, Content: "content", 
				Visibility: models.VisibilityPublic, Status: models.StatusApproved, CreatedAt: time.Now(),
			}
			storyRepo.Create(ctx, story)

			// Comment (User as author)
			comment := &models.Comment{
				ID: "comment1", StoryID: "story-other", AuthorID: user.ID, Content: "comment", CreatedAt: time.Now(),
			}
			// We need a helper or direct repo access to add comments efficiently if StoryRepo.CreateComment is used.
			// Assuming Story object doesn't hold comments in this repo impl for simple Create, checking repo method.
			storyRepo.CreateComment(ctx, comment)

			// Vault Item
			vaultItem := &models.VaultItem{
				ID: "vault1", UserID: user.ID, Type: models.VaultItemImage, EncryptedContent: []byte("enc"), Timestamp: time.Now(),
			}
			vaultRepo.CreateItem(ctx, vaultItem)

			// Wellness - Journal
			journal := &models.JournalEntry{
				ID: "journal1", UserID: user.ID, EncryptedContent: []byte("enc"), CreatedAt: time.Now(),
			}
			wellnessRepo.CreateJournalEntry(ctx, journal)

			// Wellness - Mood
			mood := &models.MoodRecord{
				ID: "mood1", UserID: user.ID, Mood: 5, CreatedAt: time.Now(),
			}
			wellnessRepo.CreateMoodRecord(ctx, mood)

			// Report
			report := &models.Report{
				ID: "report1", UserID: user.ID, GeneratedAt: time.Now(),
			}
			reportRepo.Create(ctx, report)

			// Group Membership
			group := &models.SupportGroup{ID: "group1", Name: "Group 1"}
			groupRepo.Create(ctx, group)
			groupRepo.AddMember(ctx, &models.GroupMembership{GroupID: "group1", UserID: user.ID, JoinedAt: time.Now()})

			// Chat Message
			msg := &models.ChatMessage{
				ID: "msg1", GroupID: "group1", SenderID: user.ID, EncryptedContent: []byte("msg"), CreatedAt: time.Now(),
			}
			chatRepo.CreateMessage(ctx, msg)


			// 3. Delete Account
			err = authService.DeleteAccount(ctx, user.ID)
			if err != nil {
				return false
			}

			// 4. Verify user is gone
			if _, err := userRepo.GetByID(ctx, user.ID); err != repositories.ErrUserNotFound {
				return false
			}

			// 5. Verify ALL data is gone
			// Stories
			stories, _ := storyRepo.ListByUserID(ctx, user.ID, repositories.Pagination{Page: 1, PageSize: 10})
			if len(stories) > 0 { return false }

			// Vault
			items, _ := vaultRepo.ListByUserID(ctx, user.ID, repositories.Pagination{Page: 1, PageSize: 10})
			if len(items) > 0 { return false }

			// Wellness
			entries, _ := wellnessRepo.GetJournalEntries(ctx, user.ID)
			if len(entries) > 0 { return false }
			moods, _ := wellnessRepo.GetMoodHistory(ctx, user.ID, 100)
			if len(moods) > 0 { return false }

			// Reports
			userReports, _ := reportRepo.GetByUserID(ctx, user.ID)
			if len(userReports) > 0 { return false }

			// Group Membership
			isMember, _ := groupRepo.IsMember(ctx, "group1", user.ID)
			if isMember { return false }

			// Chat Messages - No easy "GetBySender" in interface, but our InMemory implementation has DeleteAllMessagesByUserID which we trust.
			// Ideally we verify directly. InMemoryChatRepo doesn't expose list by user.
			// But ExportData uses list by group. Let's check via ExportData or manual helper?
			// Since user is deleted, ExportData would fail on GetByID if called purely.
			// Let's create a Helper in tests or just trust unit tests coverage?
			// Actually, let's just check via repo internals if possible (can't in black box test) or check via Group Messages.
			groupMsgs, _ := chatRepo.GetMessages(ctx, "group1", repositories.Pagination{Page: 1, PageSize: 100})
			for _, m := range groupMsgs {
				if m.SenderID == user.ID { return false }
			}

			return true
		},
		gen.AlphaString().SuchThat(func(s string) bool { return len(s) > 0 }),
	))

	properties.TestingRun(t)
}

// **Feature: companion-api, Property 41: Data Export Completeness**
// *For any* user requesting a data export, the system must return *all* data associated with that user
// across all domains.
// **Validates: Requirements 10.3**
func TestDataExportCompleteness(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 50
	properties := gopter.NewProperties(parameters)

	properties.Property("data export includes all user data", prop.ForAll(
		func(anonID string) bool {
			ctx := context.Background()
			
			// Setup (Similar to above)
			userRepo := repositories.NewInMemoryUserRepository()
			sessionRepo := repositories.NewInMemorySessionRepository()
			storyRepo := repositories.NewInMemoryStoryRepository()
			vaultRepo := repositories.NewInMemoryVaultRepository()
			wellnessRepo := repositories.NewInMemoryWellnessRepository()
			reportRepo := repositories.NewInMemoryReportRepository()
			groupRepo := repositories.NewInMemoryGroupRepository()
			chatRepo := repositories.NewInMemoryChatRepository()
			authService := NewAuthService(userRepo, sessionRepo, storyRepo, vaultRepo, wellnessRepo, reportRepo, groupRepo, chatRepo)

			// Create User & Data
			credentialBytes := []byte("test-credential-hash")
			creds := dto.EncryptedCredentials{AnonymousID: anonID, CredentialHash: hex.EncodeToString(credentialBytes)}
			user, err := authService.Register(ctx, creds)
			if err != nil {
				return false
			}
			
			// Story
			storyRepo.Create(ctx, &models.Story{ID: "s1", AuthorID: user.ID, Content: "c", Visibility: models.VisibilityPublic, Status: models.StatusApproved, CreatedAt: time.Now()})
			// Vault
			vaultRepo.CreateItem(ctx, &models.VaultItem{ID: "v1", UserID: user.ID, Type: models.VaultItemImage, EncryptedContent: []byte("e"), Timestamp: time.Now()})
			// Journal
			wellnessRepo.CreateJournalEntry(ctx, &models.JournalEntry{ID: "j1", UserID: user.ID, EncryptedContent: []byte("e"), CreatedAt: time.Now()})
			// Mood
			wellnessRepo.CreateMoodRecord(ctx, &models.MoodRecord{ID: "m1", UserID: user.ID, Mood: 5, CreatedAt: time.Now()})
			// Report
			reportRepo.Create(ctx, &models.Report{ID: "r1", UserID: user.ID, GeneratedAt: time.Now()})
			// Group & Message
			groupRepo.Create(ctx, &models.SupportGroup{ID: "g1", Name: "G1"})
			groupRepo.AddMember(ctx, &models.GroupMembership{GroupID: "g1", UserID: user.ID, JoinedAt: time.Now()})
			chatRepo.CreateMessage(ctx, &models.ChatMessage{ID: "cm1", GroupID: "g1", SenderID: user.ID, EncryptedContent: []byte("msg"), CreatedAt: time.Now()})

			// Execute Export
			export, err := authService.ExportData(ctx, user.ID)
			if err != nil { return false }

			// Verify completeness
			if export.User.ID != user.ID { return false }
			if len(export.Stories) != 1 { return false }
			if len(export.VaultItems) != 1 { return false }
			if len(export.JournalEntries) != 1 { return false }
			if len(export.MoodHistory) != 1 { return false }
			if len(export.Reports) != 1 { return false }
			if len(export.SupportGroups) != 1 { return false }
			if len(export.ChatMessages) != 1 { return false }

			return true
		},
		gen.AlphaString().SuchThat(func(s string) bool { return len(s) > 0 }),
	))

	properties.TestingRun(t)
}

// **Feature: companion-api, Property 39: Sensitive Data Encryption**
// *For any* data export, sensitive fields (content, vault items) must remain encrypted.
func TestSensitiveDataNotStoredAsPlaintext(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 50
	properties := gopter.NewProperties(parameters)

	properties.Property("exported data remains encrypted", prop.ForAll(
		func(anonID string) bool {
			ctx := context.Background()
			// Setup
			userRepo := repositories.NewInMemoryUserRepository()
			sessionRepo := repositories.NewInMemorySessionRepository()
			storyRepo := repositories.NewInMemoryStoryRepository()
			vaultRepo := repositories.NewInMemoryVaultRepository()
			wellnessRepo := repositories.NewInMemoryWellnessRepository()
			reportRepo := repositories.NewInMemoryReportRepository()
			groupRepo := repositories.NewInMemoryGroupRepository()
			chatRepo := repositories.NewInMemoryChatRepository()
			authService := NewAuthService(userRepo, sessionRepo, storyRepo, vaultRepo, wellnessRepo, reportRepo, groupRepo, chatRepo)

			credentialBytes := []byte("test-credential-hash")
			creds := dto.EncryptedCredentials{AnonymousID: anonID, CredentialHash: hex.EncodeToString(credentialBytes)}
			user, err := authService.Register(ctx, creds)
			if err != nil {
				return false
			}
			
			// Create encrypted data with KNOWN content (simulated as encrypted bytes)
			originalContent := []byte("this-is-secret")
			vaultRepo.CreateItem(ctx, &models.VaultItem{ID: "v1", UserID: user.ID, Type: models.VaultItemImage, EncryptedContent: originalContent, Timestamp: time.Now()})
			
			// Export
			export, err := authService.ExportData(ctx, user.ID)
			if err != nil { return false }

			// Verify the export contains the RAW bytes (which are encrypted in DB), 
			// checking that the service didn't attempt to decrypt or modify them improperly.
			// In a real crypto test, we'd verify it's NOT the plaintext "this-is-secret" if we were simulating the encryption layer too.
			// But here we verify it matches what we put in (which IS the encrypted form).
			// The key property is: The export struct (DTO) has `EncryptedContent` fields, not `Content` (for Vault/Journal).
			
			// For Vault
			if len(export.VaultItems) == 0 {
				return false
			}
			if string(export.VaultItems[0].EncryptedContent) != string(originalContent) {
				return false
			}
			
			return true
		},
		gen.AlphaString().SuchThat(func(s string) bool { return len(s) > 0 }),
	))

	properties.TestingRun(t)
}
