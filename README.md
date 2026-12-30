# Resource Manager

A simple, self-contained **Go** web application built with **Gin** and backed by a local **SQLite** database (`modernc.org/sqlite`, pure Go). It manages shared resource objects with admin-authored metadata (`name`, `description`) and duration-based booking leases (`available` / `booked`) with both automatic expiration and manual release, exposed through an embedded **HTML Web UI** and a **JSON REST API**.

## Features

- **Two-account HTTP Basic Auth** (`admin` and `user`) configured via a local TOML file (`crypto/subtle` constant-time verification).
- **Role-based permissions:**
  - **Admin:** Create, edit (even while booked), and delete (only while `available`) resources; book resources; force-release any active booking.
  - **User:** View resources, book `available` resources, and release own bookings.
  - `booked_by` is always derived from the authenticated Basic Auth username.
- **Duration-based leases:** Supply positive durations such as `30s`, `45m`, `2h`, `1h30m`, `1d`, or `2d12h` (lease starts immediately in UTC). Leases expire automatically when their period ends and can also be released manually.
- **Dual interface:** Server-rendered HTML dashboard at `/` (`//go:embed`, zero external CDNs) plus JSON REST API at `/api/v1/resources` and public `GET /health`.
- **Local persistence:** State is persisted across HTTP calls and server restarts in a single SQLite file (WAL mode).

## Prerequisites

- **Go `1.24.4`** (or compatible Go toolchain)
- **GNU Make** (for `Makefile` targets)

## Configuration

Copy the sample TOML config and customize credentials, listen address, or SQLite path:

```bash
cp config.example.toml config.toml
```

`config.toml` format:

```toml
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth.admin]
username = "admin"
password = "change-me-admin"

[auth.user]
username = "user"
password = "change-me-user"
```

Config path resolution order: `-config <path>` CLI flag → `RM_CONFIG` environment variable → `./config.toml`. Unknown TOML keys, empty fields, or colliding usernames fail fast on startup. The parent directory of `db_path` is created automatically.

## Makefile Targets

Use the root [`Makefile`](Makefile) for common local build, execution, and test tasks:

| Target | Command | Description |
|---|---|---|
| `help` | `make help` | List available Makefile targets |
| `build` | `make build` | Build the `./resource-manager` binary from `./cmd/server` |
| `run` | `make run` | Run the server locally using `CONFIG` (default: `config.toml`) |
| `test` | `make test` | Run `go vet ./...` and all Go tests with `-race -count=1` |
| `vet` | `make vet` | Run `go vet ./...` across all packages |
| `clean` | `make clean` | Remove the compiled `./resource-manager` binary |

Override variables as needed, for example:

```bash
make run CONFIG=my-config.toml
make build BINARY=server
```

## Building and Running Locally

### Using Make

```bash
# 1. Create your local config file (gitignored)
cp config.example.toml config.toml

# 2. Run all tests
make test

# 3. Build the binary
make build

# 4. Run directly via Make (or execute ./resource-manager -config config.toml)
make run
```

### Using Go directly

```bash
GOTOOLCHAIN=local go build -o resource-manager ./cmd/server
./resource-manager -config config.toml
```

To run all tests directly without Make:

```bash
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -race -count=1 ./...
```

## Usage Examples

Once running on `http://localhost:8080`:

- **Web UI:** Open `http://localhost:8080/` in a browser and sign in with the `admin` or `user` credentials from `config.toml`.
- **Health check (public):**
  ```bash
  curl -s http://localhost:8080/health
  ```
- **Create a resource (admin only):**
  ```bash
  curl -s -u admin:change-me-admin -X POST http://localhost:8080/api/v1/resources \
    -H 'Content-Type: application/json' \
    -d '{"name":"Lab Server 1","description":"Shared test runner"}'
  ```
- **Book a resource (user or admin):**
  ```bash
  curl -s -u user:change-me-user -X POST http://localhost:8080/api/v1/resources/1/book \
    -H 'Content-Type: application/json' \
    -d '{"duration":"2h"}'
  ```
- **List resources (user or admin):**
  ```bash
  curl -s -u user:change-me-user http://localhost:8080/api/v1/resources
  ```
- **Release a booking (owner or admin force-release):**
  ```bash
  curl -s -u user:change-me-user -X POST http://localhost:8080/api/v1/resources/1/release
  ```

## Project Layout

```text
.
├── Makefile                    # Local build, run, test, and clean targets
├── config.example.toml         # Sample TOML configuration
├── cmd/server/                 # Server entrypoint & graceful shutdown
├── internal/
│   ├── auth/                   # Two-account HTTP Basic Auth & admin guard
│   ├── config/                 # Strict TOML config loader & validator
│   ├── duration/               # Positive duration parser (s/m/h + d)
│   ├── handler/                # Gin router, JSON REST API & embedded HTML Web UI
│   ├── model/                  # Domain structs & API DTOs
│   └── store/                  # Pure-Go SQLite store (WAL, lazy auto-expiry, CRUD)
└── topics/resource-manager/    # SDLC requirements, design, spec & review docs
```
