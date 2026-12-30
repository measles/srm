# Resource Manager

A simple, self-contained **Go** web application built with **Gin** and backed by a local **SQLite** database (`modernc.org/sqlite`, pure Go). It manages shared resource objects with admin-authored metadata (`name`, `description`) and duration-based booking leases (`available` / `booked`) with both automatic expiration and manual release, protected by a **stateless HS256 JWT** authentication schema across an embedded **HTML Web UI** and a **JSON REST API**.

![Main screen](main-screen.png)

## Features

- **Stateless HS256 JWT authentication** (pure Go stdlib, zero external JWT libraries) backed by TOML-configured role accounts (`[[auth.admins]]` and optional `[[auth.users]]`) and domain-separated access/refresh signing keys:
  - **Access (auth) token:** short-lived JWT, TTL up to **15 minutes max** (default `15m`).
  - **Refresh (renew) token:** sliding JWT, TTL up to **2 hours max** (default `2h`); renewing issues both a fresh access token and a fresh refresh token.
  - **JSON API:** `Authorization: Bearer <access_token>` with `POST /api/v1/auth/login` and `POST /api/v1/auth/refresh`.
  - **Web UI:** Embedded `/login` page setting `HttpOnly; SameSite=Lax` JWT cookies (`rm_access_token`, `rm_refresh_token`), transparent sliding renewal when an access cookie expires while the refresh cookie is valid, and a **Log off** button (`POST /ui/logout`).
- **Role-based permissions:**
  - **Admin:** Create, edit (even while booked), and delete (only while `available`) resources; book resources; force-release any active booking (including bookings held by other admins or users).
  - **User:** View resources, book `available` resources, and release only their own bookings (not bookings held by other users).
  - `booked_by` is always derived from the verified JWT `sub` claim (never client-supplied).
- **Duration-based leases:** Supply positive durations such as `30s`, `45m`, `2h`, `1h30m`, `1d`, or `2d12h` (lease starts immediately in UTC). Leases expire automatically when their period ends and can also be released manually.
- **Dual interface:** Server-rendered HTML dashboard at `/` (`//go:embed`, zero external CDNs) plus JSON REST API at `/api/v1/resources` and public `GET /health`.
- **Local persistence:** Resource state persists across HTTP calls and server restarts in a single SQLite file (WAL mode).

## Prerequisites

- **Go `1.24.4`** (or compatible Go toolchain) — for local builds/tests
- **GNU Make** — for `Makefile` targets
- **Docker** or **Podman** *(optional)* — for container image builds/runs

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

[[auth.admins]]
username = "admin"
password = "change-me-admin"

# Additional admins can be added by repeating [[auth.admins]]:
# [[auth.admins]]
# username = "admin2"
# password = "change-me-admin2"

[[auth.users]]
username = "user"
password = "change-me-user"

# Additional users can be added by repeating [[auth.users]]:
# [[auth.users]]
# username = "user2"
# password = "change-me-user2"
```

Validation rules:
- Config path resolution order: `-config <path>` CLI flag → `RM_CONFIG` environment variable → `./config.toml`.
- `auth.jwt_secret` is required and must be at least **32 characters**.
- `auth.access_ttl` defaults to `15m` and must be within `[1s, 15m]`.
- `auth.refresh_ttl` defaults to `2h`, must be within `[1s, 2h]`, and must be `>= auth.access_ttl`.
- At least one admin account (`[[auth.admins]]`) is required; regular user accounts (`[[auth.users]]`) are optional (`>= 0`).
- Every account must have a non-empty `username` and `password`, and all usernames must be globally distinct across both `[[auth.admins]]` and `[[auth.users]]`.
- Unknown TOML keys (including legacy `[auth.admin]` and `[auth.user]` tables), empty fields, or colliding usernames fail fast on startup. The parent directory of `db_path` is created automatically.

## Makefile Targets

Use the root [`Makefile`](Makefile) for common local build, execution, test, and container tasks:

| Target | Command | Description |
|---|---|---|
| `help` | `make help` | List available Makefile targets |
| `build` | `make build` | Build the `./resource-manager` binary from `./cmd/server` |
| `run` | `make run` | Run the server locally using `CONFIG` (default: `config.toml`) |
| `test` | `make test` | Run `go vet ./...` and all Go tests with `-race -count=1` |
| `vet` | `make vet` | Run `go vet ./...` across all packages |
| `clean` | `make clean` | Remove the compiled `./resource-manager` binary |
| `docker-build` | `make docker-build` | Build the container image using Docker (`IMAGE=resource-manager:latest`) |
| `podman-build` | `make podman-build` | Build the container image using Podman (`IMAGE=resource-manager:latest`) |
| `docker-run` | `make docker-run` | Run the container using Docker with mounted `CONFIG` and persistent `/data` volume |
| `podman-run` | `make podman-run` | Run the container using Podman with mounted `CONFIG` and persistent `/data` volume |

Override variables as needed, for example:

```bash
make run CONFIG=my-config.toml
make build BINARY=server
make docker-build IMAGE_TAG=v1.0.0
make podman-build IMAGE_NAME=myorg/resource-manager IMAGE_TAG=v1.0.0
make podman-run PORT=9090 CONFIG=config.toml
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

## Container Image (Docker / Podman)

The repository includes a multi-stage [`Dockerfile`](Dockerfile) (compatible with both **Docker** and **Podman**) and a [`.dockerignore`](.dockerignore) file:

- **Builder stage (`golang:1.24.4-alpine`):** Compiles a static pure-Go binary (`CGO_ENABLED=0`) using `modernc.org/sqlite` with no C toolchain required.
- **Runtime stage (`alpine:3.21`):** Runs as non-root user `app` (UID/GID `1000`), sets `RM_CONFIG=/etc/resource-manager/config.toml`, exposes port `8080`, and declares `/data` as the SQLite persistence volume.
- **Secret isolation:** `.dockerignore` excludes `config.toml` and local SQLite files so credentials and local databases are never baked into the image; mount your config read-only at runtime.

### Building the Image

Using Make:

```bash
# With Docker
make docker-build

# With Podman
make podman-build

# Custom image name/tag
make docker-build IMAGE_NAME=myorg/resource-manager IMAGE_TAG=v1.0.0
make podman-build IMAGE_NAME=myorg/resource-manager IMAGE_TAG=v1.0.0
```

Or directly with Docker / Podman:

```bash
docker build -t resource-manager:latest .
podman build -t resource-manager:latest .
```

### Running the Container

Prepare a local `config.toml` (copied from `config.example.toml`) with `db_path = "/data/resources.db"` (so SQLite writes inside the mounted `/data` volume) and a strong `jwt_secret` (`>= 32` characters). Because `WORKDIR` inside the container is `/data`, the default `db_path = "./data/resources.db"` also resolves inside `/data`, though setting `db_path = "/data/resources.db"` is clearest.

Using Make:

```bash
# With Docker
make docker-run

# With Podman
make podman-run
```

Or directly with Docker / Podman:

```bash
# Docker
docker run --rm -p 8080:8080 \
  -v "$(pwd)/config.toml:/etc/resource-manager/config.toml:ro" \
  -v resource-manager-data:/data \
  resource-manager:latest

# Podman (add ,Z to bind mounts on SELinux-enforcing hosts such as Fedora/RHEL)
podman run --rm -p 8080:8080 \
  -v "$(pwd)/config.toml:/etc/resource-manager/config.toml:ro" \
  -v resource-manager-data:/data \
  resource-manager:latest
```

## Usage Examples

Once running on `http://localhost:8080`:

- **Web UI:** Open `http://localhost:8080/` in a browser (redirects to `/login` when signed out), sign in with any configured `admin` or `user` account from `config.toml`, and use the **Log off** button in the top-right header to sign out or switch accounts.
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
├── Dockerfile                  # Multi-stage static Go build (Docker & Podman compatible)
├── .dockerignore               # Excludes local secrets, DBs, git & docs from build context
├── Makefile                    # Local build, run, vet, test, clean & Docker/Podman targets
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
