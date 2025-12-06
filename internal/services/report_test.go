// Package services contains report tests for the Companion API.
package services

import (
	"context"
	"testing"
	"time"

	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestReportContainsSelectedItems tests Property 26: Report contains selected items.
// A generated report should contain exactly the vault items that were selected.
// Validates: Requirements 7.1
func TestReportContainsSelectedItems(t *testing.T) {
	reportRepo := repositories.NewInMemoryReportRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	reportService := NewReportService(reportRepo, advocateRepo, shareLinkRepo, vaultRepo)

	ctx := context.Background()
	userID := "test-user"

	// Create vault items
	item1 := &models.VaultItem{ID: "item-1", UserID: userID, Type: "text", Timestamp: time.Now().UTC()}
	item2 := &models.VaultItem{ID: "item-2", UserID: userID, Type: "file", Timestamp: time.Now().UTC()}
	item3 := &models.VaultItem{ID: "item-3", UserID: userID, Type: "note", Timestamp: time.Now().UTC()}
	vaultRepo.CreateItem(ctx, item1)
	vaultRepo.CreateItem(ctx, item2)
	vaultRepo.CreateItem(ctx, item3)

	// Generate report with only items 1 and 3
	report, err := reportService.Generate(ctx, userID, []string{"item-1", "item-3"})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Verify report contains exactly the selected items
	if len(report.Items) != 2 {
		t.Errorf("Expected 2 items in report, got %d", len(report.Items))
	}

	itemIDs := make(map[string]bool)
	for _, item := range report.Items {
		itemIDs[item.ID] = true
	}

	if !itemIDs["item-1"] {
		t.Error("Report should contain item-1")
	}
	if !itemIDs["item-3"] {
		t.Error("Report should contain item-3")
	}
	if itemIDs["item-2"] {
		t.Error("Report should NOT contain item-2")
	}
}

// TestAdvocatesAreVerified tests Property 27: Advocates are verified.
// GetAdvocates should only return verified advocates.
// Validates: Requirements 7.2
func TestAdvocatesAreVerified(t *testing.T) {
	reportRepo := repositories.NewInMemoryReportRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	reportService := NewReportService(reportRepo, advocateRepo, shareLinkRepo, vaultRepo)

	ctx := context.Background()

	// Create verified and unverified advocates
	advocateRepo.Create(ctx, &models.Advocate{
		ID:           "verified-1",
		Organization: "Legal Aid",
		Verified:     true,
	})
	advocateRepo.Create(ctx, &models.Advocate{
		ID:           "unverified-1",
		Organization: "Unknown Org",
		Verified:     false,
	})
	advocateRepo.Create(ctx, &models.Advocate{
		ID:           "verified-2",
		Organization: "Crisis Center",
		Verified:     true,
	})

	// Get advocates
	advocates, err := reportService.GetAdvocates(ctx)
	if err != nil {
		t.Fatalf("GetAdvocates failed: %v", err)
	}

	// Should only have verified advocates
	if len(advocates) != 2 {
		t.Errorf("Expected 2 verified advocates, got %d", len(advocates))
	}

	for _, adv := range advocates {
		if !adv.Verified {
			t.Errorf("Advocate %s should be verified", adv.ID)
		}
	}
}

// TestReportHasIntegrityMetadata tests Property 28: Report has integrity metadata.
// A generated report should include a checksum and timestamp.
// Validates: Requirements 7.3
func TestReportHasIntegrityMetadata(t *testing.T) {
	reportRepo := repositories.NewInMemoryReportRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	reportService := NewReportService(reportRepo, advocateRepo, shareLinkRepo, vaultRepo)

	ctx := context.Background()
	userID := "test-user"

	// Create a vault item
	item := &models.VaultItem{ID: "item-1", UserID: userID, Type: "text", Timestamp: time.Now().UTC()}
	vaultRepo.CreateItem(ctx, item)

	// Generate report
	report, err := reportService.Generate(ctx, userID, []string{"item-1"})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Verify integrity metadata
	if report.Checksum == "" {
		t.Error("Report should have a checksum")
	}

	if report.GeneratedAt.IsZero() {
		t.Error("Report should have a generation timestamp")
	}

	// Checksum should be a hex string of reasonable length
	if len(report.Checksum) < 16 {
		t.Errorf("Checksum too short: %s", report.Checksum)
	}
}

// TestShareLinksHaveExpiration tests Property 29: Share links have expiration.
// Created share links should have an expiration time in the future.
// Validates: Requirements 7.4
func TestShareLinksHaveExpiration(t *testing.T) {
	reportRepo := repositories.NewInMemoryReportRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	reportService := NewReportService(reportRepo, advocateRepo, shareLinkRepo, vaultRepo)

	ctx := context.Background()
	userID := "test-user"

	// Create prerequisite data
	item := &models.VaultItem{ID: "item-1", UserID: userID, Type: "text", Timestamp: time.Now().UTC()}
	vaultRepo.CreateItem(ctx, item)

	report, _ := reportService.Generate(ctx, userID, []string{"item-1"})

	advocate := &models.Advocate{ID: "adv-1", Organization: "Legal Aid", Verified: true}
	advocateRepo.Create(ctx, advocate)

	// Create share link with 24-hour expiration
	expiresDuration := 24 * time.Hour
	link, err := reportService.ShareReport(ctx, userID, report.ID, advocate.ID, expiresDuration)
	if err != nil {
		t.Fatalf("ShareReport failed: %v", err)
	}

	// Verify expiration is set
	if link.ExpiresAt.IsZero() {
		t.Error("Share link should have an expiration time")
	}

	// Expiration should be in the future
	if link.ExpiresAt.Before(time.Now()) {
		t.Error("Expiration should be in the future")
	}

	// Expiration should be approximately 24 hours from now
	expectedExpiry := time.Now().Add(expiresDuration)
	if link.ExpiresAt.Sub(expectedExpiry) > time.Minute {
		t.Error("Expiration should be close to 24 hours from now")
	}
}

// TestRevocationInvalidatesAllLinks tests Property 30: Revocation invalidates all links.
// Revoking access should invalidate all share links for a report.
// Validates: Requirements 7.5
func TestRevocationInvalidatesAllLinks(t *testing.T) {
	reportRepo := repositories.NewInMemoryReportRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	reportService := NewReportService(reportRepo, advocateRepo, shareLinkRepo, vaultRepo)

	ctx := context.Background()
	userID := "test-user"

	// Create prerequisite data
	item := &models.VaultItem{ID: "item-1", UserID: userID, Type: "text", Timestamp: time.Now().UTC()}
	vaultRepo.CreateItem(ctx, item)

	report, _ := reportService.Generate(ctx, userID, []string{"item-1"})

	advocate1 := &models.Advocate{ID: "adv-1", Organization: "Legal Aid", Verified: true}
	advocate2 := &models.Advocate{ID: "adv-2", Organization: "Crisis Center", Verified: true}
	advocateRepo.Create(ctx, advocate1)
	advocateRepo.Create(ctx, advocate2)

	// Create multiple share links
	link1, _ := reportService.ShareReport(ctx, userID, report.ID, advocate1.ID, 24*time.Hour)
	link2, _ := reportService.ShareReport(ctx, userID, report.ID, advocate2.ID, 48*time.Hour)

	// Validate links work before revocation
	_, err := reportService.ValidateShareLink(ctx, link1.Token)
	if err != nil {
		t.Fatalf("Link1 should be valid before revocation: %v", err)
	}

	// Revoke access
	err = reportService.RevokeAccess(ctx, userID, report.ID)
	if err != nil {
		t.Fatalf("RevokeAccess failed: %v", err)
	}

	// Both links should now be invalid
	_, err = reportService.ValidateShareLink(ctx, link1.Token)
	if err == nil {
		t.Error("Link1 should be invalid after revocation")
	}

	_, err = reportService.ValidateShareLink(ctx, link2.Token)
	if err == nil {
		t.Error("Link2 should be invalid after revocation")
	}
}
