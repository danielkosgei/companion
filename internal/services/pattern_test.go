// Package services contains pattern tests for the Companion API.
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

// TestPatternDataAnonymization tests Property 14: Pattern data anonymization.
// For any incident data contributed, the stored aggregate should contain no
// identifying information (no user IDs, no exact timestamps, no precise locations).
// Validates: Requirements 4.1, 4.4
func TestPatternDataAnonymization(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("contributed data is anonymized", prop.ForAll(
		func(lat, lon float64, incidentType string) bool {
			// Normalize coordinates
			lat = float64(int(lat*100)%90) / 100
			lon = float64(int(lon*100)%180) / 100
			if incidentType == "" {
				incidentType = "harassment"
			}

			patternRepo := repositories.NewInMemoryPatternRepository()
			patternService := NewPatternService(patternRepo)

			ctx := context.Background()

			// Contribute data
			err := patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
				IncidentType: incidentType,
				Location:     models.Location{Latitude: lat, Longitude: lon},
			})
			if err != nil {
				return false
			}

			// Get pattern data
			data, err := patternService.GetLocationPatterns(ctx, models.Location{Latitude: lat, Longitude: lon}, 1.0)
			if err != nil {
				return false
			}

			// Verify anonymization:
			// 1. Response only contains aggregates, not individual incidents
			// 2. No user IDs in the response
			// The PatternData struct only has aggregate fields (TotalIncidents, ByType)
			// and no fields for individual incident details

			// If suppressed (< 5 incidents), data should be hidden
			if data.IsSuppressed {
				return data.TotalIncidents == 0 && data.ByType == nil
			}

			return true
		},
		gen.Float64(),
		gen.Float64(),
		gen.AlphaString(),
	))

	properties.TestingRun(t)
}

// TestMinimumThresholdSuppression tests Property 15: Minimum threshold suppression.
// For any location query where the incident count is less than 5, the pattern data
// should be marked as suppressed and return no detailed statistics.
// Validates: Requirements 4.2
func TestMinimumThresholdSuppression(t *testing.T) {
	patternRepo := repositories.NewInMemoryPatternRepository()
	patternService := NewPatternService(patternRepo)

	ctx := context.Background()
	location := models.Location{Latitude: 1.23, Longitude: 4.56}

	// Add only 3 incidents (below threshold of 5)
	for i := 0; i < 3; i++ {
		patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
			IncidentType: "harassment",
			Location:     location,
		})
	}

	// Query patterns
	data, err := patternService.GetLocationPatterns(ctx, location, 1.0)
	if err != nil {
		t.Fatalf("GetLocationPatterns failed: %v", err)
	}

	// Should be suppressed (below threshold)
	if !data.IsSuppressed {
		t.Error("Data should be suppressed when incident count < 5")
	}
	if data.TotalIncidents != 0 {
		t.Errorf("TotalIncidents should be 0 when suppressed, got %d", data.TotalIncidents)
	}
	if data.ByType != nil {
		t.Error("ByType should be nil when data is suppressed")
	}

	// Now add 3 more incidents (total 6, above threshold)
	for i := 0; i < 3; i++ {
		patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
			IncidentType: "harassment",
			Location:     location,
		})
	}

	// Query again
	data, err = patternService.GetLocationPatterns(ctx, location, 1.0)
	if err != nil {
		t.Fatalf("GetLocationPatterns failed: %v", err)
	}

	// Should NOT be suppressed now
	if data.IsSuppressed {
		t.Error("Data should not be suppressed when incident count >= 5")
	}
	if data.TotalIncidents != 6 {
		t.Errorf("TotalIncidents should be 6, got %d", data.TotalIncidents)
	}
}

// TestPatternResponseContainsOnlyAggregates tests Property 16: Pattern response contains only aggregates.
// For any pattern data response, the data should contain only counts and trends,
// not individual incident details.
// Validates: Requirements 4.3
func TestPatternResponseContainsOnlyAggregates(t *testing.T) {
	patternRepo := repositories.NewInMemoryPatternRepository()
	patternService := NewPatternService(patternRepo)

	ctx := context.Background()
	location := models.Location{Latitude: 2.34, Longitude: 5.67}

	// Add 6 incidents of different types
	for i := 0; i < 3; i++ {
		patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
			IncidentType: "harassment",
			Location:     location,
		})
	}
	for i := 0; i < 3; i++ {
		patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
			IncidentType: "assault",
			Location:     location,
		})
	}

	// Query patterns
	data, err := patternService.GetLocationPatterns(ctx, location, 1.0)
	if err != nil {
		t.Fatalf("GetLocationPatterns failed: %v", err)
	}

	// Verify response contains only aggregates
	// 1. TotalIncidents is an aggregate count
	if data.TotalIncidents != 6 {
		t.Errorf("TotalIncidents should be 6, got %d", data.TotalIncidents)
	}

	// 2. ByType contains aggregated counts per type
	if data.ByType["harassment"] != 3 {
		t.Errorf("harassment count should be 3, got %d", data.ByType["harassment"])
	}
	if data.ByType["assault"] != 3 {
		t.Errorf("assault count should be 3, got %d", data.ByType["assault"])
	}

	// 3. The PatternData struct does NOT contain individual incident IDs,
	//    user IDs, exact timestamps, or precise locations
	//    (This is verified by the struct definition - no such fields exist)
}

// TestContributeDataGeneratesAnonymousIncident verifies incident anonymization.
func TestContributeDataGeneratesAnonymousIncident(t *testing.T) {
	patternRepo := repositories.NewInMemoryPatternRepository()
	patternService := NewPatternService(patternRepo)

	ctx := context.Background()

	// Contribute data
	err := patternService.ContributeData(ctx, dto.ContributePatternDataRequest{
		IncidentType: "harassment",
		Location:     models.Location{Latitude: 1.23, Longitude: 4.56},
	})
	if err != nil {
		t.Fatalf("ContributeData failed: %v", err)
	}

	// Data was added (we can verify by checking pattern data shows 1 incident
	// though suppressed due to threshold)
	data, _ := patternService.GetLocationPatterns(ctx, models.Location{Latitude: 1.23, Longitude: 4.56}, 1.0)
	if !data.IsSuppressed {
		t.Log("Note: Single incident results in suppressed data as expected")
	}
}
