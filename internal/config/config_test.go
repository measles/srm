// Simple Resource Manager
// Copyright (C) 2026  Andrej Zacharevicz
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testValidJWTSecret = "SUP3R-S3CR3T-JWT-SIGNING-KEY-32-CHARS-PLUS"

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func TestLoadExampleConfig(t *testing.T) {
	examplePath := filepath.Join("..", "..", "config.example.toml")
	cfg, err := Load(examplePath)
	if err != nil {
		t.Fatalf("Load(%q) unexpected error: %v", examplePath, err)
	}

	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, ":8080")
	}
	if cfg.DBPath != "./data/resources.db" {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, "./data/resources.db")
	}
	if cfg.Auth.JWTSecret != "change-me-use-a-long-random-secret-at-least-32-chars" {
		t.Errorf("Auth.JWTSecret = %q, want example secret", cfg.Auth.JWTSecret)
	}
	if len(cfg.Auth.JWTSecret) < MinJWTSecretLen {
		t.Errorf("len(Auth.JWTSecret) = %d, want >= %d", len(cfg.Auth.JWTSecret), MinJWTSecretLen)
	}
	if cfg.Auth.AccessTTL != "15m" {
		t.Errorf("Auth.AccessTTL = %q, want %q", cfg.Auth.AccessTTL, "15m")
	}
	if cfg.Auth.RefreshTTL != "2h" {
		t.Errorf("Auth.RefreshTTL = %q, want %q", cfg.Auth.RefreshTTL, "2h")
	}
	accessTTL, err := cfg.Auth.AccessTokenTTL()
	if err != nil {
		t.Fatalf("AccessTokenTTL() unexpected error: %v", err)
	}
	if accessTTL != 15*time.Minute {
		t.Errorf("AccessTokenTTL() = %v, want %v", accessTTL, 15*time.Minute)
	}
	refreshTTL, err := cfg.Auth.RefreshTokenTTL()
	if err != nil {
		t.Fatalf("RefreshTokenTTL() unexpected error: %v", err)
	}
	if refreshTTL != 2*time.Hour {
		t.Errorf("RefreshTokenTTL() = %v, want %v", refreshTTL, 2*time.Hour)
	}
	if len(cfg.Auth.Admins) != 1 || cfg.Auth.Admins[0].Username != "admin" || cfg.Auth.Admins[0].Password != "change-me-admin" {
		t.Errorf("Auth.Admins = %+v, want [{Username:admin Password:change-me-admin}]", cfg.Auth.Admins)
	}
	if len(cfg.Auth.Users) != 1 || cfg.Auth.Users[0].Username != "user" || cfg.Auth.Users[0].Password != "change-me-user" {
		t.Errorf("Auth.Users = %+v, want [{Username:user Password:change-me-user}]", cfg.Auth.Users)
	}
}

func TestLoadValidConfigTrimsFieldsAndPreservesSecrets(t *testing.T) {
	const paddedSecret = "  jwt secret with spaces and at least 32 chars  "
	content := `
listen_addr = "  127.0.0.1:9090  "
db_path = "  /tmp/test.db  "

[auth]
jwt_secret = "` + paddedSecret + `"
access_ttl = "  10m  "
refresh_ttl = "  1h30m  "

[[auth.admins]]
username = "  ops-admin  "
password = "  admin pass with spaces  "

[[auth.admins]]
username = "  sec-admin  "
password = " sec-pass "

[[auth.users]]
username = "  qa-user  "
password = " user-pass "

[[auth.users]]
username = "\tdev-user\t"
password = "  dev pass  "
`
	path := writeTempConfig(t, content)

	cfg, err := Load("  " + path + "  ")
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, "127.0.0.1:9090")
	}
	if cfg.DBPath != "/tmp/test.db" {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, "/tmp/test.db")
	}
	if cfg.Auth.AccessTTL != "10m" {
		t.Errorf("Auth.AccessTTL = %q, want %q", cfg.Auth.AccessTTL, "10m")
	}
	if cfg.Auth.RefreshTTL != "1h30m" {
		t.Errorf("Auth.RefreshTTL = %q, want %q", cfg.Auth.RefreshTTL, "1h30m")
	}
	if len(cfg.Auth.Admins) != 2 {
		t.Fatalf("len(Auth.Admins) = %d, want 2", len(cfg.Auth.Admins))
	}
	if cfg.Auth.Admins[0].Username != "ops-admin" || cfg.Auth.Admins[1].Username != "sec-admin" {
		t.Errorf("Auth.Admins usernames = [%q, %q], want [ops-admin, sec-admin]", cfg.Auth.Admins[0].Username, cfg.Auth.Admins[1].Username)
	}
	if len(cfg.Auth.Users) != 2 {
		t.Fatalf("len(Auth.Users) = %d, want 2", len(cfg.Auth.Users))
	}
	if cfg.Auth.Users[0].Username != "qa-user" || cfg.Auth.Users[1].Username != "dev-user" {
		t.Errorf("Auth.Users usernames = [%q, %q], want [qa-user, dev-user]", cfg.Auth.Users[0].Username, cfg.Auth.Users[1].Username)
	}
	// Secrets and passwords containing non-whitespace characters must not be silently mutated.
	if cfg.Auth.JWTSecret != paddedSecret {
		t.Errorf("Auth.JWTSecret was unexpectedly modified: got %q", cfg.Auth.JWTSecret)
	}
	if cfg.Auth.Admins[0].Password != "  admin pass with spaces  " || cfg.Auth.Admins[1].Password != " sec-pass " {
		t.Errorf("Auth.Admins passwords were unexpectedly modified: got %+v", cfg.Auth.Admins)
	}
	if cfg.Auth.Users[0].Password != " user-pass " || cfg.Auth.Users[1].Password != "  dev pass  " {
		t.Errorf("Auth.Users passwords were unexpectedly modified: got %+v", cfg.Auth.Users)
	}
}

func TestLoadAdminOnlyConfigValid(t *testing.T) {
	content := `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "` + testValidJWTSecret + `"

[[auth.admins]]
username = "solo-admin"
password = "solo-admin-password"
`
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load(admin-only) unexpected error: %v", err)
	}
	if len(cfg.Auth.Admins) != 1 || cfg.Auth.Admins[0].Username != "solo-admin" {
		t.Errorf("Auth.Admins = %+v, want solo-admin", cfg.Auth.Admins)
	}
	if len(cfg.Auth.Users) != 0 {
		t.Errorf("len(Auth.Users) = %d, want 0", len(cfg.Auth.Users))
	}
}

func TestLoadDefaultTTLsWhenOmitted(t *testing.T) {
	t.Run("both access_ttl and refresh_ttl omitted default to 15m and 2h", func(t *testing.T) {
		content := `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "` + testValidJWTSecret + `"

[[auth.admins]]
username = "admin"
password = "admin-password"

[[auth.users]]
username = "user"
password = "user-password"
`
		cfg, err := Load(writeTempConfig(t, content))
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.Auth.AccessTTL != "15m" {
			t.Errorf("Auth.AccessTTL = %q, want %q", cfg.Auth.AccessTTL, "15m")
		}
		if cfg.Auth.RefreshTTL != "2h" {
			t.Errorf("Auth.RefreshTTL = %q, want %q", cfg.Auth.RefreshTTL, "2h")
		}
		accessTTL, err := cfg.Auth.AccessTokenTTL()
		if err != nil || accessTTL != DefaultAccessTTL {
			t.Errorf("AccessTokenTTL() = (%v, %v), want (%v, nil)", accessTTL, err, DefaultAccessTTL)
		}
		refreshTTL, err := cfg.Auth.RefreshTokenTTL()
		if err != nil || refreshTTL != DefaultRefreshTTL {
			t.Errorf("RefreshTokenTTL() = (%v, %v), want (%v, nil)", refreshTTL, err, DefaultRefreshTTL)
		}
	})

	t.Run("only access_ttl omitted defaults to 15m", func(t *testing.T) {
		content := `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "` + testValidJWTSecret + `"
refresh_ttl = "1h"

[[auth.admins]]
username = "admin"
password = "admin-password"

[[auth.users]]
username = "user"
password = "user-password"
`
		cfg, err := Load(writeTempConfig(t, content))
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.Auth.AccessTTL != "15m" {
			t.Errorf("Auth.AccessTTL = %q, want %q", cfg.Auth.AccessTTL, "15m")
		}
		if got, err := cfg.Auth.AccessTokenTTL(); err != nil || got != 15*time.Minute {
			t.Errorf("AccessTokenTTL() = (%v, %v), want (15m, nil)", got, err)
		}
		if got, err := cfg.Auth.RefreshTokenTTL(); err != nil || got != time.Hour {
			t.Errorf("RefreshTokenTTL() = (%v, %v), want (1h, nil)", got, err)
		}
	})

	t.Run("only refresh_ttl omitted defaults to 2h", func(t *testing.T) {
		content := `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "5m"

[[auth.admins]]
username = "admin"
password = "admin-password"

[[auth.users]]
username = "user"
password = "user-password"
`
		cfg, err := Load(writeTempConfig(t, content))
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.Auth.RefreshTTL != "2h" {
			t.Errorf("Auth.RefreshTTL = %q, want %q", cfg.Auth.RefreshTTL, "2h")
		}
		if got, err := cfg.Auth.AccessTokenTTL(); err != nil || got != 5*time.Minute {
			t.Errorf("AccessTokenTTL() = (%v, %v), want (5m, nil)", got, err)
		}
		if got, err := cfg.Auth.RefreshTokenTTL(); err != nil || got != 2*time.Hour {
			t.Errorf("RefreshTokenTTL() = (%v, %v), want (2h, nil)", got, err)
		}
	})
}

func TestLoadValidCustomTTLsAndBoundaries(t *testing.T) {
	exact32Secret := strings.Repeat("k", MinJWTSecretLen)
	if len(exact32Secret) != 32 {
		t.Fatalf("test setup error: exact32Secret len = %d", len(exact32Secret))
	}

	cases := []struct {
		name           string
		jwtSecret      string
		accessTTL      string
		refreshTTL     string
		wantAccessTTL  time.Duration
		wantRefreshTTL time.Duration
	}{
		{
			name:           "exact 32-char secret and exact max TTL boundaries",
			jwtSecret:      exact32Secret,
			accessTTL:      "15m",
			refreshTTL:     "2h",
			wantAccessTTL:  15 * time.Minute,
			wantRefreshTTL: 2 * time.Hour,
		},
		{
			name:           "custom valid TTLs 5m and 30m",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "5m",
			refreshTTL:     "30m",
			wantAccessTTL:  5 * time.Minute,
			wantRefreshTTL: 30 * time.Minute,
		},
		{
			name:           "equal access and refresh TTL at 1s minimum boundary",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "1s",
			refreshTTL:     "1s",
			wantAccessTTL:  time.Second,
			wantRefreshTTL: time.Second,
		},
		{
			name:           "equal access and refresh TTL at 15m boundary",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "15m",
			refreshTTL:     "15m",
			wantAccessTTL:  15 * time.Minute,
			wantRefreshTTL: 15 * time.Minute,
		},
		{
			name:           "equal access and refresh TTL at 1m",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "1m",
			refreshTTL:     "1m",
			wantAccessTTL:  time.Minute,
			wantRefreshTTL: time.Minute,
		},
		{
			name:           "alternate equivalent units at exact ceilings (900s / 120m)",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "900s",
			refreshTTL:     "120m",
			wantAccessTTL:  15 * time.Minute,
			wantRefreshTTL: 2 * time.Hour,
		},
		{
			name:           "short second-based access and compound refresh TTL",
			jwtSecret:      testValidJWTSecret,
			accessTTL:      "30s",
			refreshTTL:     "1h30m",
			wantAccessTTL:  30 * time.Second,
			wantRefreshTTL: 90 * time.Minute,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "` + tc.jwtSecret + `"
access_ttl = "` + tc.accessTTL + `"
refresh_ttl = "` + tc.refreshTTL + `"

[[auth.admins]]
username = "admin"
password = "admin-password"

[[auth.users]]
username = "user"
password = "user-password"
`
			cfg, err := Load(writeTempConfig(t, content))
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			gotAccess, err := cfg.Auth.AccessTokenTTL()
			if err != nil {
				t.Fatalf("AccessTokenTTL() unexpected error: %v", err)
			}
			if gotAccess != tc.wantAccessTTL {
				t.Errorf("AccessTokenTTL() = %v, want %v", gotAccess, tc.wantAccessTTL)
			}
			gotRefresh, err := cfg.Auth.RefreshTokenTTL()
			if err != nil {
				t.Fatalf("RefreshTokenTTL() unexpected error: %v", err)
			}
			if gotRefresh != tc.wantRefreshTTL {
				t.Errorf("RefreshTokenTTL() = %v, want %v", gotRefresh, tc.wantRefreshTTL)
			}
		})
	}
}

func TestLoadFileAndParseErrors(t *testing.T) {
	t.Run("empty path", func(t *testing.T) {
		if _, err := Load(""); err == nil {
			t.Fatal("Load(\"\") expected error, got nil")
		}
	})

	t.Run("whitespace-only path", func(t *testing.T) {
		if _, err := Load("   \t\n  "); err == nil {
			t.Fatal("Load(whitespace) expected error, got nil")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.toml")
		if _, err := Load(missing); err == nil {
			t.Fatalf("Load(%q) expected error, got nil", missing)
		}
	})

	t.Run("malformed TOML syntax", func(t *testing.T) {
		path := writeTempConfig(t, `listen_addr = ":8080"
[[auth.admins
username = "admin"
`)
		if _, err := Load(path); err == nil {
			t.Fatal("Load(malformed TOML) expected error, got nil")
		}
	})

	t.Run("unknown top-level key rejected without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"
listen_address = ":9090"

[auth]
jwt_secret = "`+testValidJWTSecret+`"

[[auth.admins]]
username = "admin"
password = "secret-admin-value"

[[auth.users]]
username = "user"
password = "secret-user-value"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown key, got nil")
		}
		if !strings.Contains(err.Error(), "listen_address") {
			t.Errorf("error %q should mention unknown key 'listen_address'", err.Error())
		}
		if strings.Contains(err.Error(), "secret-admin-value") ||
			strings.Contains(err.Error(), "secret-user-value") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})

	t.Run("unknown field inside auth.admins rejected without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "`+testValidJWTSecret+`"

[[auth.admins]]
username = "admin"
password = "secret-admin-value"
role = "superuser"

[[auth.users]]
username = "user"
password = "secret-user-value"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown nested key in auth.admins, got nil")
		}
		if !strings.Contains(err.Error(), "auth.admins.role") {
			t.Errorf("error %q should mention unknown key 'auth.admins.role'", err.Error())
		}
		if strings.Contains(err.Error(), "secret-admin-value") ||
			strings.Contains(err.Error(), "secret-user-value") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})

	t.Run("unknown field inside auth.users rejected without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "`+testValidJWTSecret+`"

[[auth.admins]]
username = "admin"
password = "secret-admin-value"

[[auth.users]]
username = "user"
password = "secret-user-value"
extra = "nope"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown nested key in auth.users, got nil")
		}
		if !strings.Contains(err.Error(), "auth.users.extra") {
			t.Errorf("error %q should mention unknown key 'auth.users.extra'", err.Error())
		}
		if strings.Contains(err.Error(), "secret-admin-value") ||
			strings.Contains(err.Error(), "secret-user-value") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})

	t.Run("legacy auth.admin and auth.user rejected as unknown keys without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "`+testValidJWTSecret+`"

[auth.admin]
username = "admin"
password = "secret-legacy-admin-pw"

[auth.user]
username = "user"
password = "secret-legacy-user-pw"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for legacy [auth.admin]/[auth.user], got nil")
		}
		if !strings.Contains(err.Error(), "auth.admin") || !strings.Contains(err.Error(), "auth.user") {
			t.Errorf("error %q should mention unknown legacy keys auth.admin and auth.user", err.Error())
		}
		if strings.Contains(err.Error(), "secret-legacy-admin-pw") ||
			strings.Contains(err.Error(), "secret-legacy-user-pw") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})

	t.Run("unknown auth key rejected without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "`+testValidJWTSecret+`"
issuer = "custom"

[[auth.admins]]
username = "admin"
password = "secret-admin-value"

[[auth.users]]
username = "user"
password = "secret-user-value"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown auth key, got nil")
		}
		if !strings.Contains(err.Error(), "auth.issuer") {
			t.Errorf("error %q should mention unknown key 'auth.issuer'", err.Error())
		}
		if strings.Contains(err.Error(), "secret-admin-value") ||
			strings.Contains(err.Error(), "secret-user-value") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})

	t.Run("unknown section rejected without leaking secrets", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth]
jwt_secret = "`+testValidJWTSecret+`"

[[auth.admins]]
username = "admin"
password = "secret-admin-value"

[[auth.users]]
username = "user"
password = "secret-user-value"

[auth.guest]
username = "guest"
password = "guest-password"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown section, got nil")
		}
		if strings.Contains(err.Error(), "secret-admin-value") ||
			strings.Contains(err.Error(), "secret-user-value") ||
			strings.Contains(err.Error(), "guest-password") ||
			strings.Contains(err.Error(), testValidJWTSecret) {
			t.Errorf("error leaked sensitive credential or jwt_secret: %q", err.Error())
		}
	})
}

func TestLoadValidationFailuresAndNoSecretLeak(t *testing.T) {
	const (
		adminSecret  = "SUP3R-S3CR3T-ADMIN-PW"
		admin2Secret = "SUP3R-S3CR3T-ADMIN2-PW"
		userSecret   = "SUP3R-S3CR3T-USER-PW"
		user2Secret  = "SUP3R-S3CR3T-USER2-PW"
		shortSecret  = "SHORT-JWT-SECRET-31-BYTES-12345" // 31 bytes (< 32)
	)
	if len(shortSecret) != 31 {
		t.Fatalf("test setup error: len(shortSecret) = %d, want 31", len(shortSecret))
	}

	cases := []struct {
		name         string
		toml         string
		wantContains string
		noLeak       []string
	}{
		{
			name: "missing listen_addr",
			toml: `
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "listen_addr",
		},
		{
			name: "whitespace listen_addr",
			toml: `
listen_addr = "   "
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "listen_addr",
		},
		{
			name: "missing db_path",
			toml: `
listen_addr = ":8080"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "db_path",
		},
		{
			name: "whitespace db_path",
			toml: `
listen_addr = ":8080"
db_path = "\t  "
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "db_path",
		},
		{
			name: "missing jwt_secret",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.jwt_secret",
		},
		{
			name: "empty jwt_secret",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = ""
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.jwt_secret",
		},
		{
			name: "whitespace-only short jwt_secret",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "   \t\n   "
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.jwt_secret",
		},
		{
			name: "whitespace-only long jwt_secret (40 spaces)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + strings.Repeat(" ", 40) + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.jwt_secret",
		},
		{
			name: "short jwt_secret (31 chars boundary)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + shortSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "at least 32",
			noLeak:       []string{shortSecret},
		},
		{
			name: "access_ttl below 1s (500ms)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "500ms"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl exceeds 15m by 1s",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "15m1s"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl exceeds 15m (16m)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "16m"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl exceeds 15m (1d)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "1d"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "refresh_ttl below 1s (500ms)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "1s"
refresh_ttl = "500ms"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl exceeds 2h by 1s",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "15m"
refresh_ttl = "2h1s"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl exceeds 2h (3h)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "15m"
refresh_ttl = "3h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl exceeds 2h (1d)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "15m"
refresh_ttl = "1d"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "access_ttl zero",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "0s"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl negative",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "-5m"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl signed positive",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "+5m"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "access_ttl invalid string",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "fifteen-minutes"
refresh_ttl = "2h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.access_ttl",
		},
		{
			name: "refresh_ttl zero",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "5m"
refresh_ttl = "0m"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl negative",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "5m"
refresh_ttl = "-1h"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl invalid string",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "5m"
refresh_ttl = "two-hours"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl less than access_ttl (10m vs 5m)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "10m"
refresh_ttl = "5m"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl less than access_ttl by 1s",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
access_ttl = "15m"
refresh_ttl = "14m59s"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "refresh_ttl less than defaulted access_ttl (15m vs 10m)",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
refresh_ttl = "10m"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
`,
			wantContains: "auth.refresh_ttl",
		},
		{
			name: "zero admins rejected",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.admins",
		},
		{
			name: "missing admin[0] username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
password = "` + adminSecret + `"
`,
			wantContains: "auth.admins[0].username",
		},
		{
			name: "whitespace admin[0] username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "   "
password = "` + adminSecret + `"
`,
			wantContains: "auth.admins[0].username",
		},
		{
			name: "missing admin[1] username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.admins]]
username = "\t "
password = "` + admin2Secret + `"
`,
			wantContains: "auth.admins[1].username",
		},
		{
			name: "missing admin[0] password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
`,
			wantContains: "auth.admins[0].password",
		},
		{
			name: "whitespace admin[1] password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.admins]]
username = "admin2"
password = " \t\n "
`,
			wantContains: "auth.admins[1].password",
		},
		{
			name: "missing user[0] username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
password = "` + userSecret + `"
`,
			wantContains: "auth.users[0].username",
		},
		{
			name: "whitespace user[1] username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
[[auth.users]]
username = "   "
password = "` + user2Secret + `"
`,
			wantContains: "auth.users[1].username",
		},
		{
			name: "missing user[0] password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
`,
			wantContains: "auth.users[0].password",
		},
		{
			name: "whitespace user[1] password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
[[auth.users]]
username = "user2"
password = "    "
`,
			wantContains: "auth.users[1].password",
		},
		{
			name: "duplicate admin-admin usernames",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "ops"
password = "` + adminSecret + `"
[[auth.admins]]
username = "  ops  "
password = "` + admin2Secret + `"
`,
			wantContains: "distinct",
		},
		{
			name: "duplicate user-user usernames",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "admin"
password = "` + adminSecret + `"
[[auth.users]]
username = "dev"
password = "` + userSecret + `"
[[auth.users]]
username = "\tdev\t"
password = "` + user2Secret + `"
`,
			wantContains: "distinct",
		},
		{
			name: "duplicate admin-user usernames exact",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "shared"
password = "` + adminSecret + `"
[[auth.users]]
username = "shared"
password = "` + userSecret + `"
`,
			wantContains: "distinct",
		},
		{
			name: "duplicate admin-user usernames with whitespace padding",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth]
jwt_secret = "` + testValidJWTSecret + `"
[[auth.admins]]
username = "  shared  "
password = "` + adminSecret + `"
[[auth.users]]
username = "user"
password = "` + userSecret + `"
[[auth.users]]
username = "shared"
password = "` + user2Secret + `"
`,
			wantContains: "distinct",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempConfig(t, tc.toml)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("Load() expected validation error containing %q, got nil", tc.wantContains)
			}
			errMsg := err.Error()
			if !strings.Contains(errMsg, tc.wantContains) {
				t.Errorf("error %q does not contain %q", errMsg, tc.wantContains)
			}
			forbidden := append([]string{adminSecret, admin2Secret, userSecret, user2Secret, testValidJWTSecret}, tc.noLeak...)
			for _, secret := range forbidden {
				if secret != "" && strings.Contains(errMsg, secret) {
					t.Errorf("error leaked secret %q: %q", secret, errMsg)
				}
			}
		})
	}
}

func TestAuthConfigTTLMethodsDirect(t *testing.T) {
	t.Run("AccessTokenTTL defaults when empty or whitespace", func(t *testing.T) {
		for _, raw := range []string{"", "   \t "} {
			got, err := (AuthConfig{AccessTTL: raw}).AccessTokenTTL()
			if err != nil {
				t.Fatalf("AccessTokenTTL(%q) unexpected error: %v", raw, err)
			}
			if got != DefaultAccessTTL {
				t.Errorf("AccessTokenTTL(%q) = %v, want %v", raw, got, DefaultAccessTTL)
			}
		}
	})

	t.Run("RefreshTokenTTL defaults when empty or whitespace", func(t *testing.T) {
		for _, raw := range []string{"", "   \t "} {
			got, err := (AuthConfig{RefreshTTL: raw}).RefreshTokenTTL()
			if err != nil {
				t.Fatalf("RefreshTokenTTL(%q) unexpected error: %v", raw, err)
			}
			if got != DefaultRefreshTTL {
				t.Errorf("RefreshTokenTTL(%q) = %v, want %v", raw, got, DefaultRefreshTTL)
			}
		}
	})

	t.Run("AccessTokenTTL rejects sub-second, over-ceiling, and invalid values", func(t *testing.T) {
		for _, raw := range []string{"500ms", "999ms", "15m1s", "16m", "0s", "-1m", "bogus"} {
			if got, err := (AuthConfig{AccessTTL: raw}).AccessTokenTTL(); err == nil {
				t.Errorf("AccessTokenTTL(%q) = %v, want error", raw, got)
			}
		}
	})

	t.Run("RefreshTokenTTL rejects sub-second, over-ceiling, and invalid values", func(t *testing.T) {
		for _, raw := range []string{"500ms", "999ms", "2h1s", "3h", "0s", "-1h", "bogus"} {
			if got, err := (AuthConfig{RefreshTTL: raw}).RefreshTokenTTL(); err == nil {
				t.Errorf("RefreshTokenTTL(%q) = %v, want error", raw, got)
			}
		}
	})
}

func TestValidateDirect(t *testing.T) {
	valid := Config{
		ListenAddr: ":8080",
		DBPath:     "./data/resources.db",
		Auth: AuthConfig{
			JWTSecret: strings.Repeat("x", MinJWTSecretLen),
			Admins:    []Credentials{{Username: "admin", Password: "p1"}},
			Users:     []Credentials{{Username: "user", Password: "p2"}},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid.Validate() unexpected error: %v", err)
	}

	adminOnly := valid
	adminOnly.Auth.Users = nil
	if err := adminOnly.Validate(); err != nil {
		t.Fatalf("adminOnly.Validate() unexpected error: %v", err)
	}

	zeroAdmins := valid
	zeroAdmins.Auth.Admins = nil
	if err := zeroAdmins.Validate(); err == nil {
		t.Fatal("zeroAdmins.Validate() expected error, got nil")
	}

	collidingAdminUser := valid
	collidingAdminUser.Auth.Admins = []Credentials{{Username: "  same  ", Password: "p1"}}
	collidingAdminUser.Auth.Users = []Credentials{{Username: "same", Password: "p2"}}
	if err := collidingAdminUser.Validate(); err == nil {
		t.Fatal("collidingAdminUser.Validate() expected error, got nil")
	}

	collidingAdmins := valid
	collidingAdmins.Auth.Admins = []Credentials{
		{Username: "dup", Password: "p1"},
		{Username: " dup ", Password: "p2"},
	}
	if err := collidingAdmins.Validate(); err == nil {
		t.Fatal("collidingAdmins.Validate() expected error, got nil")
	}

	shortSecret := "SUPER-SECRET-TOO-SHORT-31-CHARS"
	if len(shortSecret) != 31 {
		t.Fatalf("test setup: len(shortSecret) = %d, want 31", len(shortSecret))
	}
	shortCfg := valid
	shortCfg.Auth.JWTSecret = shortSecret
	err := shortCfg.Validate()
	if err == nil {
		t.Fatal("shortCfg.Validate() expected error, got nil")
	}
	if strings.Contains(err.Error(), shortSecret) {
		t.Errorf("Validate() leaked short jwt_secret: %q", err.Error())
	}

	wsSecretCfg := valid
	wsSecretCfg.Auth.JWTSecret = strings.Repeat(" ", 40)
	if err := wsSecretCfg.Validate(); err == nil {
		t.Fatal("wsSecretCfg.Validate() expected error for whitespace-only secret, got nil")
	}

	invertedTTLs := valid
	invertedTTLs.Auth.AccessTTL = "10m"
	invertedTTLs.Auth.RefreshTTL = "5m"
	if err := invertedTTLs.Validate(); err == nil {
		t.Fatal("invertedTTLs.Validate() expected error when refresh_ttl < access_ttl, got nil")
	}

	subSecAccess := valid
	subSecAccess.Auth.AccessTTL = "500ms"
	if err := subSecAccess.Validate(); err == nil {
		t.Fatal("subSecAccess.Validate() expected error when access_ttl < 1s, got nil")
	}

	subSecRefresh := valid
	subSecRefresh.Auth.AccessTTL = "1s"
	subSecRefresh.Auth.RefreshTTL = "500ms"
	if err := subSecRefresh.Validate(); err == nil {
		t.Fatal("subSecRefresh.Validate() expected error when refresh_ttl < 1s, got nil")
	}

	overAccess := valid
	overAccess.Auth.AccessTTL = "15m1s"
	if err := overAccess.Validate(); err == nil {
		t.Fatal("overAccess.Validate() expected error when access_ttl > 15m, got nil")
	}

	overRefresh := valid
	overRefresh.Auth.RefreshTTL = "2h1s"
	if err := overRefresh.Validate(); err == nil {
		t.Fatal("overRefresh.Validate() expected error when refresh_ttl > 2h, got nil")
	}
}

func TestResolvePath(t *testing.T) {
	t.Run("flag takes precedence over env and default", func(t *testing.T) {
		t.Setenv(ConfigEnvVar, "/env/config.toml")
		if got := ResolvePath("  /flag/config.toml  "); got != "/flag/config.toml" {
			t.Errorf("ResolvePath() = %q, want %q", got, "/flag/config.toml")
		}
	})

	t.Run("env takes precedence over default when flag empty or whitespace", func(t *testing.T) {
		t.Setenv(ConfigEnvVar, "  /env/config.toml  ")
		if got := ResolvePath(""); got != "/env/config.toml" {
			t.Errorf("ResolvePath(\"\") = %q, want %q", got, "/env/config.toml")
		}
		if got := ResolvePath("   "); got != "/env/config.toml" {
			t.Errorf("ResolvePath(whitespace) = %q, want %q", got, "/env/config.toml")
		}
	})

	t.Run("default used when flag and env are empty or whitespace", func(t *testing.T) {
		t.Setenv(ConfigEnvVar, "")
		if got := ResolvePath(""); got != DefaultConfigPath {
			t.Errorf("ResolvePath() = %q, want %q", got, DefaultConfigPath)
		}

		t.Setenv(ConfigEnvVar, "   \t ")
		if got := ResolvePath("  "); got != DefaultConfigPath {
			t.Errorf("ResolvePath() with whitespace env = %q, want %q", got, DefaultConfigPath)
		}
	})
}
