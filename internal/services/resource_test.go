// Package services contains resource tests for the Companion API.
package services

import (
	"context"
	"fmt"
	"testing"

	"github.com/thenewkenya/companion/internal/models"
	"github.com/thenewkenya/companion/internal/repositories"
)

// TestResourcesContainRequiredCategories tests Property 22: Resources contain required categories.
// The resource list should contain resources across all required categories (hotlines, legal, medical).
// Validates: Requirements 6.1
func TestResourcesContainRequiredCategories(t *testing.T) {
	resourceRepo := repositories.NewInMemoryResourceRepository()
	resourceService := NewResourceService(resourceRepo)

	ctx := context.Background()

	// Create resources in different categories
	categories := []string{"hotline", "legal", "medical", "shelter"}
	for i, cat := range categories {
		resource := &models.Resource{
			ID:          fmt.Sprintf("resource-%d", i),
			Name:        fmt.Sprintf("%s Resource", cat),
			Category:    cat,
			Description: "Test resource",
			ContactInfo: "123-456-7890",
			IsEmergency: cat == "hotline",
			Active:      true,
		}
		resourceRepo.Create(ctx, resource)
	}

	// Get by each category
	for _, cat := range categories {
		resources, err := resourceService.GetByCategory(ctx, cat)
		if err != nil {
			t.Fatalf("GetByCategory failed: %v", err)
		}
		if len(resources) == 0 {
			t.Errorf("Category %s should have at least 1 resource", cat)
		}
		// Verify all returned resources are in the correct category
		for _, res := range resources {
			if res.Category != cat {
				t.Errorf("Resource %s has wrong category: got %s, want %s", res.ID, res.Category, cat)
			}
		}
	}
}

// TestLocationResourcesOrderedByProximity tests Property 23: Location resources ordered by proximity.
// Resources returned for a location query should be sorted by distance from the query location.
// Validates: Requirements 6.2
func TestLocationResourcesOrderedByProximity(t *testing.T) {
	resourceRepo := repositories.NewInMemoryResourceRepository()
	resourceService := NewResourceService(resourceRepo)

	ctx := context.Background()
	userLocation := models.Location{Latitude: 0.0, Longitude: 0.0}

	// Create resources at different distances
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "far",
		Name:        "Far Resource",
		Category:    "medical",
		Location:    &models.Location{Latitude: 5.0, Longitude: 5.0}, // ~700km
		Active:      true,
	})
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "near",
		Name:        "Near Resource",
		Category:    "medical",
		Location:    &models.Location{Latitude: 0.1, Longitude: 0.1}, // ~14km
		Active:      true,
	})
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "medium",
		Name:        "Medium Resource",
		Category:    "medical",
		Location:    &models.Location{Latitude: 1.0, Longitude: 1.0}, // ~157km
		Active:      true,
	})

	// Get resources by location with large radius
	resources, err := resourceService.GetByLocation(ctx, userLocation, 100000)
	if err != nil {
		t.Fatalf("GetByLocation failed: %v", err)
	}

	if len(resources) != 3 {
		t.Errorf("Expected 3 resources, got %d", len(resources))
	}

	// Verify sorted by proximity (nearest first)
	if len(resources) >= 3 {
		if resources[0].ID != "near" {
			t.Errorf("First resource should be 'near', got %s", resources[0].ID)
		}
		if resources[1].ID != "medium" {
			t.Errorf("Second resource should be 'medium', got %s", resources[1].ID)
		}
		if resources[2].ID != "far" {
			t.Errorf("Third resource should be 'far', got %s", resources[2].ID)
		}
	}
}

// TestResourcesHaveGuidanceFields tests Property 24: Resources have guidance fields.
// Each resource should include next steps / guidance information.
// Validates: Requirements 6.4
func TestResourcesHaveGuidanceFields(t *testing.T) {
	resourceRepo := repositories.NewInMemoryResourceRepository()
	resourceService := NewResourceService(resourceRepo)

	ctx := context.Background()

	// Create a resource with guidance
	resource := &models.Resource{
		ID:          "guided-resource",
		Name:        "Guided Resource",
		Category:    "legal",
		Description: "Legal assistance",
		ContactInfo: "555-LEGAL",
		NextSteps:   "1. Call the hotline. 2. Document your situation. 3. Await callback.",
		Active:      true,
	}
	resourceRepo.Create(ctx, resource)

	// Retrieve and verify
	resources, err := resourceService.GetByCategory(ctx, "legal")
	if err != nil {
		t.Fatalf("GetByCategory failed: %v", err)
	}

	if len(resources) == 0 {
		t.Fatal("Expected at least 1 resource")
	}

	// Verify NextSteps field is present
	if resources[0].NextSteps == "" {
		t.Error("Resource should have NextSteps guidance field populated")
	}
}

// TestInactiveResourcesExcluded tests Property 25: Inactive resources excluded.
// Resources with Active=false should not appear in any query results.
// Validates: Requirements 6.5
func TestInactiveResourcesExcluded(t *testing.T) {
	resourceRepo := repositories.NewInMemoryResourceRepository()
	resourceService := NewResourceService(resourceRepo)

	ctx := context.Background()

	// Create active and inactive resources
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "active",
		Name:        "Active Resource",
		Category:    "hotline",
		IsEmergency: true,
		Active:      true,
	})
	resourceRepo.Create(ctx, &models.Resource{
		ID:          "inactive",
		Name:        "Inactive Resource",
		Category:    "hotline",
		IsEmergency: true,
		Active:      false, // Inactive
	})

	// Get emergency resources
	resources, err := resourceService.GetEmergencyResources(ctx)
	if err != nil {
		t.Fatalf("GetEmergencyResources failed: %v", err)
	}

	// Should only have the active resource
	if len(resources) != 1 {
		t.Errorf("Expected 1 active resource, got %d", len(resources))
	}

	// Verify no inactive resources
	for _, res := range resources {
		if res.ID == "inactive" {
			t.Error("Inactive resource should not be returned")
		}
	}

	// Also test GetByCategory
	catResources, _ := resourceService.GetByCategory(ctx, "hotline")
	if len(catResources) != 1 {
		t.Errorf("Expected 1 active resource by category, got %d", len(catResources))
	}
}
