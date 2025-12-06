.PHONY: help build run test lint security clean docker-up docker-down docker-logs migrate-up migrate-down

# Variables
BINARY_NAME=companion
MAIN_PATH=./cmd/api
COVERAGE_FILE=coverage.out
COVERAGE_HTML=coverage.html

# Default target
help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Available targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# Build targets
build: ## Build the application
	@echo "Building $(BINARY_NAME)..."
	@go build -v -o $(BINARY_NAME) $(MAIN_PATH)
	@echo "Build complete: $(BINARY_NAME)"

run: ## Run the application
	@echo "Running $(BINARY_NAME)..."
	@go run $(MAIN_PATH)

# Test targets
test: ## Run all tests
	@echo "Running tests..."
	@go test -v ./...

test-race: ## Run tests with race detector
	@echo "Running tests with race detector..."
	@go test -v -race ./...

test-coverage: ## Run tests with coverage
	@echo "Running tests with coverage..."
	@go test -v -coverprofile=$(COVERAGE_FILE) ./...
	@go tool cover -html=$(COVERAGE_FILE) -o $(COVERAGE_HTML)
	@echo "Coverage report generated: $(COVERAGE_HTML)"

test-services: ## Run service tests only
	@echo "Running service tests..."
	@go test -v ./internal/services/...

# Lint targets
lint: ## Run golangci-lint
	@echo "Running linter..."
	@golangci-lint run --timeout=5m

lint-fix: ## Run linter and auto-fix issues
	@echo "Running linter with auto-fix..."
	@golangci-lint run --timeout=5m --fix

# Security targets
security: ## Run gosec security scanner
	@echo "Running security scanner..."
	@gosec ./...

# Docker targets
docker-up: ## Start Docker Compose services
	@echo "Starting Docker Compose services..."
	@docker compose up -d
	@echo "Services started. Use 'make docker-logs' to view logs."

docker-down: ## Stop Docker Compose services
	@echo "Stopping Docker Compose services..."
	@docker compose down

docker-logs: ## View Docker Compose logs
	@docker compose logs -f

docker-clean: ## Stop and remove Docker volumes
	@echo "Stopping and removing Docker volumes..."
	@docker compose down -v

# Database targets
migrate-up: ## Check migration status (migrations run automatically on container startup)
	@echo "Note: Migrations run automatically when Docker Compose starts the postgres container."
	@echo "Migrations are located in ./migrations/ and are applied from /docker-entrypoint-initdb.d/"
	@echo ""
	@echo "To reset the database and re-run migrations:"
	@echo "  make docker-clean  # Remove volumes"
	@echo "  make docker-up     # Start fresh (migrations will run automatically)"

migrate-down: ## Show migration rollback info
	@echo "To rollback migrations, you need to:"
	@echo "  1. Stop containers: make docker-down"
	@echo "  2. Remove volumes: make docker-clean"
	@echo "  3. Start fresh: make docker-up"
	@echo ""
	@echo "Or manually run: docker compose exec postgres psql -U postgres -d companion -f /docker-entrypoint-initdb.d/001_initial_schema.down.sql"

migrate-status: ## Check database migration status
	@echo "Checking database status..."
	@docker compose exec postgres psql -U postgres -d companion -c "\dt" 2>/dev/null || echo "Database not accessible. Is Docker Compose running?"

migrate-reset: docker-down docker-clean docker-up ## Reset database (clean + restart with fresh migrations)
	@echo "Database reset complete. Migrations have been applied."

# Development targets
dev: docker-up ## Start development environment (Docker + app)
	@echo "Waiting for services to be ready..."
	@sleep 3
	@echo "Starting application..."
	@go run $(MAIN_PATH)

dev-test: docker-up ## Run tests with Docker services
	@echo "Waiting for services to be ready..."
	@sleep 5
	@go test -v ./...

# Code quality targets
check: lint security ## Run all code quality checks
	@echo "All checks passed!"

format: ## Format Go code
	@echo "Formatting code..."
	@go fmt ./...
	@goimports -w .

vet: ## Run go vet
	@echo "Running go vet..."
	@go vet ./...

# Cleanup targets
clean: ## Remove build artifacts
	@echo "Cleaning build artifacts..."
	@rm -f $(BINARY_NAME)
	@rm -f $(COVERAGE_FILE) $(COVERAGE_HTML)
	@go clean ./...

clean-all: clean docker-clean ## Remove all artifacts and Docker volumes
	@echo "Cleaned all artifacts and Docker volumes"

# Install dependencies
deps: ## Download and verify dependencies
	@echo "Downloading dependencies..."
	@go mod download
	@go mod verify

deps-update: ## Update dependencies
	@echo "Updating dependencies..."
	@go get -u ./...
	@go mod tidy

deps-tidy: ## Tidy dependencies
	@echo "Tidying dependencies..."
	@go mod tidy

# Install tools
install-tools: ## Install development tools
	@echo "Installing development tools..."
	@go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	@go install github.com/securego/gosec/v2/cmd/gosec@latest
	@echo "Tools installed to $$(go env GOPATH)/bin"

# CI targets
ci: deps test-race lint security ## Run all CI checks
	@echo "CI checks complete!"

# API documentation
docs: ## Generate API documentation (requires swagger/redoc)
	@echo "API documentation available at:"
	@echo "  - OpenAPI spec: openapi.yaml"
	@echo "  - View at: https://editor.swagger.io/"
	@echo "  - Or use: docker run -p 8081:8080 -e SWAGGER_JSON=/openapi.yaml -v $$(pwd)/openapi.yaml:/openapi.yaml swaggerapi/swagger-ui"

# Quick development workflow
quick-check: format vet test ## Quick check: format, vet, and test
	@echo "Quick check complete!"

