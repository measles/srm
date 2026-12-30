package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	if cfg.Auth.Admin.Username != "admin" {
		t.Errorf("Auth.Admin.Username = %q, want %q", cfg.Auth.Admin.Username, "admin")
	}
	if cfg.Auth.Admin.Password != "change-me-admin" {
		t.Errorf("Auth.Admin.Password = %q, want %q", cfg.Auth.Admin.Password, "change-me-admin")
	}
	if cfg.Auth.User.Username != "user" {
		t.Errorf("Auth.User.Username = %q, want %q", cfg.Auth.User.Username, "user")
	}
	if cfg.Auth.User.Password != "change-me-user" {
		t.Errorf("Auth.User.Password = %q, want %q", cfg.Auth.User.Password, "change-me-user")
	}
}

func TestLoadValidConfigTrimsFieldsAndPreservesPasswords(t *testing.T) {
	content := `
listen_addr = "  127.0.0.1:9090  "
db_path = "  /tmp/test.db  "

[auth.admin]
username = "  ops-admin  "
password = "  admin pass with spaces  "

[auth.user]
username = "  qa-user  "
password = " user-pass "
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
	if cfg.Auth.Admin.Username != "ops-admin" {
		t.Errorf("Auth.Admin.Username = %q, want %q", cfg.Auth.Admin.Username, "ops-admin")
	}
	if cfg.Auth.User.Username != "qa-user" {
		t.Errorf("Auth.User.Username = %q, want %q", cfg.Auth.User.Username, "qa-user")
	}
	// Passwords containing non-whitespace characters must not be silently mutated.
	if cfg.Auth.Admin.Password != "  admin pass with spaces  " {
		t.Errorf("Auth.Admin.Password was unexpectedly modified: got %q", cfg.Auth.Admin.Password)
	}
	if cfg.Auth.User.Password != " user-pass " {
		t.Errorf("Auth.User.Password was unexpectedly modified: got %q", cfg.Auth.User.Password)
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
[auth.admin
username = "admin"
`)
		if _, err := Load(path); err == nil {
			t.Fatal("Load(malformed TOML) expected error, got nil")
		}
	})

	t.Run("unknown top-level key rejected", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"
listen_address = ":9090"

[auth.admin]
username = "admin"
password = "secret-admin-value"

[auth.user]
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
		if strings.Contains(err.Error(), "secret-admin-value") || strings.Contains(err.Error(), "secret-user-value") {
			t.Errorf("error leaked plaintext password: %q", err.Error())
		}
	})

	t.Run("unknown nested key rejected", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth.admin]
username = "admin"
password = "secret-admin-value"
role = "superuser"

[auth.user]
username = "user"
password = "secret-user-value"
`)
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected error for unknown nested key, got nil")
		}
		if !strings.Contains(err.Error(), "auth.admin.role") {
			t.Errorf("error %q should mention unknown key 'auth.admin.role'", err.Error())
		}
		if strings.Contains(err.Error(), "secret-admin-value") || strings.Contains(err.Error(), "secret-user-value") {
			t.Errorf("error leaked plaintext password: %q", err.Error())
		}
	})

	t.Run("unknown section rejected", func(t *testing.T) {
		path := writeTempConfig(t, `
listen_addr = ":8080"
db_path = "./data/resources.db"

[auth.admin]
username = "admin"
password = "secret-admin-value"

[auth.user]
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
		if strings.Contains(err.Error(), "secret-admin-value") || strings.Contains(err.Error(), "secret-user-value") || strings.Contains(err.Error(), "guest-password") {
			t.Errorf("error leaked plaintext password: %q", err.Error())
		}
	})
}

func TestLoadValidationFailuresAndNoPasswordLeak(t *testing.T) {
	const (
		adminSecret = "SUP3R-S3CR3T-ADMIN-PW"
		userSecret  = "SUP3R-S3CR3T-USER-PW"
	)

	cases := []struct {
		name         string
		toml         string
		wantContains string
	}{
		{
			name: "missing listen_addr",
			toml: `
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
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
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "listen_addr",
		},
		{
			name: "missing db_path",
			toml: `
listen_addr = ":8080"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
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
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "db_path",
		},
		{
			name: "missing admin username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
password = "` + adminSecret + `"
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.admin.username",
		},
		{
			name: "whitespace admin username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "   "
password = "` + adminSecret + `"
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.admin.username",
		},
		{
			name: "missing admin password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.admin.password",
		},
		{
			name: "whitespace admin password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = " \t\n "
[auth.user]
username = "user"
password = "` + userSecret + `"
`,
			wantContains: "auth.admin.password",
		},
		{
			name: "missing user username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
password = "` + userSecret + `"
`,
			wantContains: "auth.user.username",
		},
		{
			name: "whitespace user username",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
username = "   "
password = "` + userSecret + `"
`,
			wantContains: "auth.user.username",
		},
		{
			name: "missing user password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
username = "user"
`,
			wantContains: "auth.user.password",
		},
		{
			name: "whitespace user password",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "admin"
password = "` + adminSecret + `"
[auth.user]
username = "user"
password = "    "
`,
			wantContains: "auth.user.password",
		},
		{
			name: "colliding usernames exact",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "shared"
password = "` + adminSecret + `"
[auth.user]
username = "shared"
password = "` + userSecret + `"
`,
			wantContains: "distinct",
		},
		{
			name: "colliding usernames with whitespace padding",
			toml: `
listen_addr = ":8080"
db_path = "./data/resources.db"
[auth.admin]
username = "  shared  "
password = "` + adminSecret + `"
[auth.user]
username = "shared"
password = "` + userSecret + `"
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
			if !strings.Contains(err.Error(), tc.wantContains) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantContains)
			}
			if strings.Contains(err.Error(), adminSecret) || strings.Contains(err.Error(), userSecret) {
				t.Errorf("error leaked plaintext password: %q", err.Error())
			}
		})
	}
}

func TestValidateDirect(t *testing.T) {
	valid := Config{
		ListenAddr: ":8080",
		DBPath:     "./data/resources.db",
		Auth: AuthConfig{
			Admin: Credentials{Username: "admin", Password: "p1"},
			User:  Credentials{Username: "user", Password: "p2"},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid.Validate() unexpected error: %v", err)
	}

	colliding := valid
	colliding.Auth.Admin.Username = "  same  "
	colliding.Auth.User.Username = "same"
	if err := colliding.Validate(); err == nil {
		t.Fatal("colliding.Validate() expected error, got nil")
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
