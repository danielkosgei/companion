// Package services contains vault tests for the Companion API.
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

// TestFileUploadGeneratesTimestamp tests Property 11: File upload generates timestamp.
// For any file uploaded to the vault, the resulting vault item should have a non-zero timestamp.
// Validates: Requirements 3.2
func TestFileUploadGeneratesTimestamp(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("file upload generates non-zero timestamp", prop.ForAll(
		func(content []byte) bool {
			if len(content) == 0 {
				content = []byte("test content")
			}

			vaultRepo := repositories.NewInMemoryVaultRepository()
			vaultService := NewVaultService(vaultRepo)

			ctx := context.Background()
			userID := "test-user-id"

			item, err := vaultService.UploadFile(ctx, userID, dto.FileUpload{
				EncryptedData:     content,
				EncryptedMetadata: []byte("metadata"),
			})
			if err != nil {
				return false
			}

			// Timestamp should be non-zero
			return !item.Timestamp.IsZero()
		},
		gen.SliceOf(gen.UInt8()),
	))

	properties.TestingRun(t)
}

// TestVaultExportCompleteness tests Property 12: Vault export completeness.
// For any user with vault items, exporting the vault should include all items with their timestamps.
// Validates: Requirements 3.4
func TestVaultExportCompleteness(t *testing.T) {
	vaultRepo := repositories.NewInMemoryVaultRepository()
	vaultService := NewVaultService(vaultRepo)

	ctx := context.Background()
	userID := "test-user-id"

	// Create multiple vault items
	item1, err := vaultService.CreateItem(ctx, userID, dto.CreateVaultItemRequest{
		Type:             models.VaultItemText,
		EncryptedContent: []byte("item 1"),
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	item2, err := vaultService.CreateItem(ctx, userID, dto.CreateVaultItemRequest{
		Type:             models.VaultItemNote,
		EncryptedContent: []byte("item 2"),
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	item3, err := vaultService.UploadFile(ctx, userID, dto.FileUpload{
		EncryptedData:     []byte("file content"),
		EncryptedMetadata: []byte("file metadata"),
	})
	if err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}

	// Export vault
	export, err := vaultService.Export(ctx, userID)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	// Should contain all 3 items
	if len(export.Items) != 3 {
		t.Errorf("Expected 3 items in export, got %d", len(export.Items))
	}

	// All items should have timestamps
	for _, item := range export.Items {
		if item.Timestamp.IsZero() {
			t.Errorf("Item %s has zero timestamp", item.ID)
		}
	}

	// Verify all item IDs are present
	itemIDs := make(map[string]bool)
	for _, item := range export.Items {
		itemIDs[item.ID] = true
	}

	if !itemIDs[item1.ID] {
		t.Error("Item 1 not found in export")
	}
	if !itemIDs[item2.ID] {
		t.Error("Item 2 not found in export")
	}
	if !itemIDs[item3.ID] {
		t.Error("Item 3 not found in export")
	}

	// Export should have a checksum
	if export.Checksum == "" {
		t.Error("Export should have a non-empty checksum")
	}

	// Export should have a timestamp
	if export.ExportedAt.IsZero() {
		t.Error("Export should have a non-zero exported_at timestamp")
	}
}

// TestVaultItemDeletionIsPermanent tests Property 13: Vault item deletion is permanent.
// For any vault item, after deletion, the item should not be retrievable.
// Validates: Requirements 3.5
func TestVaultItemDeletionIsPermanent(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("vault item deletion is permanent", prop.ForAll(
		func(content []byte) bool {
			if len(content) == 0 {
				content = []byte("test content")
			}

			vaultRepo := repositories.NewInMemoryVaultRepository()
			vaultService := NewVaultService(vaultRepo)

			ctx := context.Background()
			userID := "test-user-id"

			// Create an item
			item, err := vaultService.CreateItem(ctx, userID, dto.CreateVaultItemRequest{
				Type:             models.VaultItemText,
				EncryptedContent: content,
			})
			if err != nil {
				return false
			}

			// Verify it exists
			_, err = vaultService.GetItem(ctx, userID, item.ID)
			if err != nil {
				return false
			}

			// Delete the item
			err = vaultService.DeleteItem(ctx, userID, item.ID)
			if err != nil {
				return false
			}

			// Item should not be retrievable
			_, err = vaultService.GetItem(ctx, userID, item.ID)
			return err != nil // Should return an error
		},
		gen.SliceOf(gen.UInt8()),
	))

	properties.TestingRun(t)
}

// TestVaultItemsAreUserIsolated tests that vault items are only accessible by their owner.
func TestVaultItemsAreUserIsolated(t *testing.T) {
	vaultRepo := repositories.NewInMemoryVaultRepository()
	vaultService := NewVaultService(vaultRepo)

	ctx := context.Background()
	user1ID := "user-1"
	user2ID := "user-2"

	// User 1 creates an item
	item, err := vaultService.CreateItem(ctx, user1ID, dto.CreateVaultItemRequest{
		Type:             models.VaultItemText,
		EncryptedContent: []byte("private content"),
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	// User 1 can access their item
	_, err = vaultService.GetItem(ctx, user1ID, item.ID)
	if err != nil {
		t.Errorf("User 1 should be able to access their item: %v", err)
	}

	// User 2 cannot access User 1's item
	_, err = vaultService.GetItem(ctx, user2ID, item.ID)
	if err == nil {
		t.Error("User 2 should not be able to access User 1's item")
	}

	// User 2's list should not include User 1's items
	items, err := vaultService.ListItems(ctx, user2ID, repositories.Pagination{Page: 1, PageSize: 100})
	if err != nil {
		t.Fatalf("ListItems failed: %v", err)
	}
	if len(items) != 0 {
		t.Errorf("User 2 should have 0 items, got %d", len(items))
	}
}

// TestCreateItemGeneratesTimestamp tests that CreateItem also generates a timestamp.
func TestCreateItemGeneratesTimestamp(t *testing.T) {
	vaultRepo := repositories.NewInMemoryVaultRepository()
	vaultService := NewVaultService(vaultRepo)

	ctx := context.Background()
	userID := "test-user-id"

	item, err := vaultService.CreateItem(ctx, userID, dto.CreateVaultItemRequest{
		Type:             models.VaultItemText,
		EncryptedContent: []byte("test content"),
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	if item.Timestamp.IsZero() {
		t.Error("Created item should have a non-zero timestamp")
	}

	if item.CreatedAt.IsZero() {
		t.Error("Created item should have a non-zero created_at timestamp")
	}
}
