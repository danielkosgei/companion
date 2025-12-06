// Package main is the entry point for the Companion API server.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/thenewkenya/companion/internal/config"
	"github.com/thenewkenya/companion/internal/handlers"
	appmw "github.com/thenewkenya/companion/internal/middleware"
	"github.com/thenewkenya/companion/internal/repositories"
	"github.com/thenewkenya/companion/internal/services"
)

func main() {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize repositories (using in-memory for now)
	// TODO: Replace with database-backed repositories when DB connection is set up
	userRepo := repositories.NewInMemoryUserRepository()
	sessionRepo := repositories.NewInMemorySessionRepository()
	storyRepo := repositories.NewInMemoryStoryRepository()
	vaultRepo := repositories.NewInMemoryVaultRepository()
	wellnessRepo := repositories.NewInMemoryWellnessRepository()
	reportRepo := repositories.NewInMemoryReportRepository()
	groupRepo := repositories.NewInMemoryGroupRepository()
	chatRepo := repositories.NewInMemoryChatRepository()
	patternRepo := repositories.NewInMemoryPatternRepository()
	resourceRepo := repositories.NewInMemoryResourceRepository()
	advocateRepo := repositories.NewInMemoryAdvocateRepository()
	shareLinkRepo := repositories.NewInMemoryShareLinkRepository()

	// Initialize services
	authService := services.NewAuthService(
		userRepo, sessionRepo, storyRepo, vaultRepo, wellnessRepo,
		reportRepo, groupRepo, chatRepo,
	)

	moderationService := services.NewModerationService(storyRepo)

	storyService := services.NewStoryService(storyRepo, moderationService)

	vaultService := services.NewVaultService(vaultRepo)

	patternService := services.NewPatternService(patternRepo)

	supportService := services.NewSupportService(groupRepo, chatRepo)

	resourceService := services.NewResourceService(resourceRepo)

	reportService := services.NewReportService(
		reportRepo, advocateRepo, shareLinkRepo, vaultRepo,
	)

	wellnessService := services.NewWellnessService(wellnessRepo, resourceRepo)

	// Initialize handlers
	authHandler := handlers.NewAuthHandler(authService)
	storyHandler := handlers.NewStoryHandler(storyService)
	vaultHandler := handlers.NewVaultHandler(vaultService)
	patternHandler := handlers.NewPatternHandler(patternService)
	supportHandler := handlers.NewSupportHandler(supportService)
	resourceHandler := handlers.NewResourceHandler(resourceService)
	reportHandler := handlers.NewReportHandler(reportService)
	wellnessHandler := handlers.NewWellnessHandler(wellnessService)
	moderationHandler := handlers.NewModerationHandler(moderationService)

	// Initialize middleware
	authMiddleware := appmw.NewAuthMiddleware(authService)
	rateLimiter := appmw.NewRateLimiter(100, time.Minute)        // 100 requests per minute for general endpoints
	authRateLimiter := appmw.NewAuthRateLimiter()                 // Stricter limits for auth endpoints
	logger := appmw.NewAnonymousLogger()

	// Setup router
	r := chi.NewRouter()

	// Apply global middleware
	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Recoverer)
	r.Use(logger.Log)
	r.Use(rateLimiter.RateLimit)

	// Health check endpoint
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK")) // Ignore write errors for health check
	})

	// API v1 routes
	r.Route("/api/v1", func(r chi.Router) {
		// Auth routes (public, with stricter rate limiting)
		r.Route("/auth", func(r chi.Router) {
			r.Use(authRateLimiter.RateLimit)
			r.Post("/register", authHandler.Register)
			r.Post("/login", authHandler.Login)
			r.Post("/refresh", authHandler.RefreshToken)
			r.With(authMiddleware.Authenticate).Post("/logout", authHandler.Logout)
			r.With(authMiddleware.Authenticate).Delete("/account", authHandler.DeleteAccount)
		})

		// Story routes (require authentication)
		r.Route("/stories", func(r chi.Router) {
			r.With(authMiddleware.Authenticate).Post("/", storyHandler.Create)
			r.Get("/", storyHandler.List) // Public listing
			r.With(authMiddleware.Authenticate).Get("/{id}", storyHandler.Get)
			r.With(authMiddleware.Authenticate).Put("/{id}", storyHandler.Update)
			r.With(authMiddleware.Authenticate).Delete("/{id}", storyHandler.Delete)
			r.With(authMiddleware.Authenticate).Post("/{id}/comments", storyHandler.AddComment)
		})

		// Vault routes (require authentication)
		r.Route("/vault", func(r chi.Router) {
			r.Use(authMiddleware.Authenticate)
			r.Post("/items", vaultHandler.CreateItem)
			r.Get("/items", vaultHandler.ListItems)
			r.Get("/items/{id}", vaultHandler.GetItem)
			r.Delete("/items/{id}", vaultHandler.DeleteItem)
			r.Post("/upload", vaultHandler.UploadFile)
			r.Get("/export", vaultHandler.Export)
		})

		// Pattern routes (public for reading, auth for contributing)
		r.Route("/patterns", func(r chi.Router) {
			r.Get("/location", patternHandler.GetLocationPatterns)
			r.Get("/trends", patternHandler.GetTrends)
			r.With(authMiddleware.Authenticate).Post("/contribute", patternHandler.ContributeData)
		})

		// Support group routes (require authentication)
		r.Route("/support", func(r chi.Router) {
			r.Use(authMiddleware.Authenticate)
			r.Get("/groups", supportHandler.ListGroups)
			r.Post("/groups/{id}/join", supportHandler.JoinGroup)
			r.Post("/groups/{id}/leave", supportHandler.LeaveGroup)
			r.Post("/groups/{id}/messages", supportHandler.SendMessage)
			r.Get("/groups/{id}/messages", supportHandler.GetMessages)
			r.Post("/block", supportHandler.BlockUser)
		})

		// Resource routes (public)
		r.Route("/resources", func(r chi.Router) {
			r.Get("/", resourceHandler.GetResources)
			r.Get("/emergency", resourceHandler.GetEmergencyResources)
			r.Post("/location", resourceHandler.GetByLocation)
			r.Get("/category/{category}", resourceHandler.GetByCategory)
		})

		// Report routes (require authentication)
		r.Route("/reports", func(r chi.Router) {
			r.Use(authMiddleware.Authenticate)
			r.Post("/generate", reportHandler.Generate)
			r.Get("/advocates", reportHandler.GetAdvocates)
			r.Post("/{id}/share", reportHandler.ShareReport)
			r.Post("/{id}/revoke", reportHandler.RevokeAccess)
		})

		// Wellness routes (require authentication)
		r.Route("/wellness", func(r chi.Router) {
			r.Get("/exercises", wellnessHandler.GetGroundingExercises) // Public
			r.With(authMiddleware.Authenticate).Post("/journal", wellnessHandler.CreateJournalEntry)
			r.With(authMiddleware.Authenticate).Get("/journal", wellnessHandler.GetJournalEntries)
			r.With(authMiddleware.Authenticate).Post("/mood", wellnessHandler.RecordMood)
			r.With(authMiddleware.Authenticate).Get("/mood", wellnessHandler.GetMoodHistory)
			r.With(authMiddleware.Authenticate).Post("/panic", wellnessHandler.ActivatePanicMode)
		})

		// Moderation routes (require authentication, typically admin-only in production)
		r.Route("/moderation", func(r chi.Router) {
			r.Use(authMiddleware.Authenticate)
			r.Post("/scan", moderationHandler.ScanContent)
			r.Get("/queue", moderationHandler.GetQueue)
			r.Post("/{type}/{id}/approve", moderationHandler.Approve)
			r.Post("/{type}/{id}/reject", moderationHandler.Reject)
		})
	})

	// Setup HTTP server
	srv := &http.Server{
		Addr:         cfg.Server.Address(),
		Handler:      r,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	// Start server in a goroutine
	go func() {
		log.Printf("Server starting on %s", cfg.Server.Address())
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed to start: %v", err)
		}
	}()

	// Wait for interrupt signal to gracefully shutdown the server
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")

	// Graceful shutdown with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	log.Println("Server exited")
}
