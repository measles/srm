# Resource Manager

A simple, self-contained **Go** web application built with **Gin** and backed by a local **SQLite** database (`modernc.org/sqlite`, pure Go). It manages shared resource objects with admin-authored metadata (`name`, `description`) and duration-based booking leases (`available` / `booked`) with both automatic expiration and manual release, protected by a **stateless HS256 JWT** authentication schema across an embedded **HTML Web UI** and a **JSON REST API**.

## Features

- **Stateless HS256 JWT authentication** (pure Go standard library, zero external JWT libraries) backed by two TOML-configured accounts (`admin` and `user`) and domain-separated access/refresh signing keys:
  - **Access (auth) token:** short-lived JWT, TTL up to **15 minutes max** (default `15m`).
  - **Refresh (renew) token:** sliding JWT, TTL up to **2 hours max** (default `2h`); renewing issues both a fresh access token and a fresh refresh token.
  - **JSON API:** `Authorization: Bearer <access_token>` with `POST /api/v1/auth/login` and `POST /api/v1/auth/refresh`.
  - **Web UI:** Embedded `/login` page setting `HttpOnly; SameSite=Lax` JWT cookies (`rm_access_token`, `rm_refresh_token`), transparent sliding renewal when an access cookie expires while the refresh cookie is valid, and a **Log off** button (`POST /ui/logout`).
- **Role-based permissions:**
  - **Admin:** Create, edit (even while booked), and delete (only while `available`) resources; book resources; force-release any active booking.
  - **User:** View resources, book `available` resources, and release own bookings.
  - `booked_by` is always derived from the verified JWT `sub` claim (never client-supplied).
- **Duration-based leases:** Supply positive durations such as `30s`, `45m`, `2h`, `1h30m`, `1d`, or `2d12h` (lease starts immediately in UTC). Leases expire automatically when their period ends and can also be released manually.
- **Dual interface:** Server-rendered HTML dashboard at `/` (`//go:embed`, zero external CDNs) plus JSON REST API at `/api/v1/resources` and public `GET /health`.
- **Local persistence:** Resource state persists across HTTP calls and server restarts in a single SQLite file (WAL mode).

## Prerequisites

- **Go `1.24.4`** (or compatible Go toolchain)
- **GNU Make** (for `Makefile` targets)

## Configuration

Copy the sample TOML config and customize `jwt_secret`, credentials, listen address, or SQLite path:

```bash
cp config.example.toml config.toml
```

`config.toml` format:

```toml
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "change-me-use-a-long-random-secret-at-least-32-chars"
access_ttl = "15m"
refresh_ttl = "2h"

[auth.admin]
username = "admin"
password = "change-me-admin"

[auth.user]
username = "user"
password = "change-me-user"
```

Validation rules:
- Config path resolution order: `-config <path>` CLI flag → `RM_CONFIG` environment variable → `./config.toml`.
- `auth.jwt_secret` is required and must be at least **32 characters**.
- `auth.access_ttl` defaults to `15m` and must be within `(0, 15m]` (`>= 1s`).
- `auth.refresh_ttl` defaults to `2h`, must be within `(0, 2h]` (`>= 1s`), and must be `>= auth.access_ttl`.
- Unknown TOML keys, empty fields, or colliding usernames fail fast on startup. The parent directory of `db_path` is created automatically.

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

- **Web UI:** Open `http://localhost:8080/` in a browser (redirects to `/login` when signed out), sign in with the `admin` or `user` credentials from `config.toml`, and use the **Log off** button in the top-right header to sign out or switch accounts.
- **Health check (public):**
  ```bash
  curl -s http://localhost:8080/health
  ```
- **Obtain access & refresh JWTs (admin or user):**
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"change-me-admin"}'
  ```
- **Renew tokens with a sliding refresh JWT:**
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/auth/refresh \
    -H 'Content-Type: application/json' \
    -d '{"refresh_token":"<REFRESH_TOKEN>"}'
  ```
- **Create a resource (admin Bearer token):**
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/resources \
    -H "Authorization: Bearer <ADMIN_ACCESS_TOKEN>" \
    -H 'Content-Type: application/json' \
    -d '{"name":"Lab Server 1","description":"Shared test runner"}'
  ```
- **Book a resource (user or admin Bearer token):**
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/resources/1/book \
    -H "Authorization: Bearer <USER_ACCESS_TOKEN>" \
    -H 'Content-Type: application/json' \
    -d '{"duration":"2h"}'
  ```
- **List resources (user or admin Bearer token):**
  ```bash
  curl -s http://localhost:8080/api/v1/resources \
    -H "Authorization: Bearer <USER_ACCESS_TOKEN>"
  ```
- **Release a booking (owner or admin force-release):**
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/resources/1/release \
    -H "Authorization: Bearer <USER_ACCESS_TOKEN>"
  ```

## Project Layout

```text
.
├── Makefile                    # Local build, run, vet, test, and clean targets
├── config.example.toml         # Sample TOML configuration (incl. jwt_secret & TTLs)
├── cmd/server/                 # Server entrypoint & graceful shutdown
├── internal/
│   ├── auth/                   # Pure-Go HS256 JWT TokenManager, Bearer & cookie middlewares
│   ├── config/                 # Strict TOML config loader & validator
│   ├── duration/               # Positive duration parser (s/m/h + d)
│   ├── handler/                # Gin router, JSON REST API & embedded HTML Web UI (/login, /, /ui/*)
│   ├── model/                  # Domain & auth DTO structs
│   └── store/                  # Pure-Go SQLite store (WAL, lazy auto-expiry, CRUD)
└── topics/resource-manager/    # SDLC requirements, design, spec & review docs
```
