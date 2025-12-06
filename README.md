# Companion API

[![Go Report Card](https://goreportcard.com/badge/github.com/thenewkenya/companion)](https://goreportcard.com/report/github.com/thenewkenya/companion)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GoDoc](https://godoc.org/github.com/thenewkenya/companion?status.svg)](https://godoc.org/github.com/thenewkenya/companion)

Companion is a secure, anonymous REST API designed to power trauma-informed support platforms. It provides encrypted storage, anonymous authentication, and pattern analysis to help users document experiences and access support safely.

## Features

*   **Anonymous Authentication**: No PII required. Accounts are secured via high-entropy anonymous identifiers.
*   **Zero-Knowledge Vault**: Client-side encryption ensures user data remains private, even from the server.
*   **Safety Pattern Analysis**: Aggregates anonymized location data to identify safety trends without compromising individual user privacy.
*   **Peer Support**: Moderated, anonymous group chat functionality.
*   **Trauma-Informed Design**: Built from the ground up to prioritize user safety and control.

## Installation

### From Source

Ensure you have [Go 1.25+](https://go.dev/dl/) installed.

```bash
git clone https://github.com/thenewkenya/companion.git
cd companion
go mod download
```

### Using Docker

```bash
docker compose up -d
```

## Configuration

The application is configured via environment variables. Copy `.env.example` to `.env` to get started:

```bash
cp .env.example .env
```

| Variable | Description | Default |
|----------|-------------|---------|
| `SERVER_PORT` | Port to listen on | `8080` |
| `DB_HOST` | PostgreSQL Host | `localhost` |
| `DB_USER` | PostgreSQL User | `postgres` |
| `DB_NAME` | Database Name | `companion` |

## Usage

Start the server:

```bash
go run ./cmd/api
```

The API will be available at `http://localhost:8080`.

### Health Check

```bash
curl http://localhost:8080/health
```

### API Documentation

Full OpenAPI specification is available in [`openapi.yaml`](./openapi.yaml).

## Project Layout

This project follows the [Standard Go Project Layout](https://github.com/golang-standards/project-layout):

*   `cmd/`: Main applications for this project.
*   `internal/`: Private application and library code.
*   `pkg/`: Library code that's ok to use by external applications.
*   `api/`: OpenAPI/Swagger specs.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1.  Fork the Project
2.  Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3.  Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4.  Push to the Branch (`git push origin feature/AmazingFeature`)
5.  Open a Pull Request

## License

This project is open source and available under the [MIT License](LICENSE).
