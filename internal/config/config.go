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
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"resource-manager/internal/duration"
)

const (
	// DefaultConfigPath is the fallback TOML config path when neither flag nor env var is set.
	DefaultConfigPath = "./config.toml"
	// ConfigEnvVar is the environment variable consulted when no -config flag is supplied.
	ConfigEnvVar = "RM_CONFIG"

	// MinJWTSecretLen enforces a minimum signing secret length for HS256 JWTs.
	MinJWTSecretLen = 32
	// DefaultAccessTTL is the default and maximum allowed auth (access) token lifetime.
	DefaultAccessTTL = 15 * time.Minute
	// MaxAccessTTL is the hard ceiling for auth (access) token lifetime.
	MaxAccessTTL = 15 * time.Minute
	// DefaultRefreshTTL is the default and maximum allowed renew (refresh) token lifetime.
	DefaultRefreshTTL = 2 * time.Hour
	// MaxRefreshTTL is the hard ceiling for renew (refresh) token lifetime.
	MaxRefreshTTL = 2 * time.Hour
)

// Credentials holds a username/password pair for authenticating a role account.
type Credentials struct {
	Username string `toml:"username"`
	Password string `toml:"password"`
}

// AuthConfig holds the JWT signing configuration and configured role accounts.
type AuthConfig struct {
	JWTSecret  string        `toml:"jwt_secret"`
	AccessTTL  string        `toml:"access_ttl"`
	RefreshTTL string        `toml:"refresh_ttl"`
	Admins     []Credentials `toml:"admins"`
	Users      []Credentials `toml:"users"`
}

// AccessTokenTTL parses and validates the access token lifetime (default 15m, min 1s, max 15m).
func (a AuthConfig) AccessTokenTTL() (time.Duration, error) {
	raw := strings.TrimSpace(a.AccessTTL)
	if raw == "" {
		return DefaultAccessTTL, nil
	}
	d, err := duration.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("auth.access_ttl: %w", err)
	}
	if d < time.Second {
		return 0, errors.New("auth.access_ttl must be at least 1s")
	}
	if d > MaxAccessTTL {
		return 0, fmt.Errorf("auth.access_ttl must not exceed %s", MaxAccessTTL)
	}
	return d, nil
}

// RefreshTokenTTL parses and validates the refresh token lifetime (default 2h, min 1s, max 2h).
func (a AuthConfig) RefreshTokenTTL() (time.Duration, error) {
	raw := strings.TrimSpace(a.RefreshTTL)
	if raw == "" {
		return DefaultRefreshTTL, nil
	}
	d, err := duration.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("auth.refresh_ttl: %w", err)
	}
	if d < time.Second {
		return 0, errors.New("auth.refresh_ttl must be at least 1s")
	}
	if d > MaxRefreshTTL {
		return 0, fmt.Errorf("auth.refresh_ttl must not exceed %s", MaxRefreshTTL)
	}
	return d, nil
}

// Validate checks JWT secret/TTL bounds, minimum admin count, non-empty credentials,
// and global username uniqueness across all configured accounts without leaking secrets.
func (a AuthConfig) Validate() error {
	if strings.TrimSpace(a.JWTSecret) == "" {
		return errors.New("auth.jwt_secret must not be empty")
	}
	if len(a.JWTSecret) < MinJWTSecretLen {
		return fmt.Errorf("auth.jwt_secret must be at least %d characters", MinJWTSecretLen)
	}
	accessTTL, err := a.AccessTokenTTL()
	if err != nil {
		return err
	}
	refreshTTL, err := a.RefreshTokenTTL()
	if err != nil {
		return err
	}
	if refreshTTL < accessTTL {
		return errors.New("auth.refresh_ttl must be greater than or equal to auth.access_ttl")
	}
	if len(a.Admins) == 0 {
		return errors.New("auth.admins must contain at least one admin account")
	}

	seen := make(map[string]string, len(a.Admins)+len(a.Users))
	for i, admin := range a.Admins {
		u := strings.TrimSpace(admin.Username)
		if u == "" {
			return fmt.Errorf("auth.admins[%d].username must not be empty", i)
		}
		if strings.TrimSpace(admin.Password) == "" {
			return fmt.Errorf("auth.admins[%d].password must not be empty", i)
		}
		label := fmt.Sprintf("auth.admins[%d]", i)
		if prev, dup := seen[u]; dup {
			return fmt.Errorf("duplicate username %q in %s and %s: all usernames must be distinct", u, label, prev)
		}
		seen[u] = label
	}
	for i, user := range a.Users {
		u := strings.TrimSpace(user.Username)
		if u == "" {
			return fmt.Errorf("auth.users[%d].username must not be empty", i)
		}
		if strings.TrimSpace(user.Password) == "" {
			return fmt.Errorf("auth.users[%d].password must not be empty", i)
		}
		label := fmt.Sprintf("auth.users[%d]", i)
		if prev, dup := seen[u]; dup {
			return fmt.Errorf("duplicate username %q in %s and %s: all usernames must be distinct", u, label, prev)
		}
		seen[u] = label
	}
	return nil
}

// Config holds the runtime configuration loaded from config.toml.
type Config struct {
	ListenAddr string     `toml:"listen_addr"`
	DBPath     string     `toml:"db_path"`
	Auth       AuthConfig `toml:"auth"`
}

// ResolvePath resolves the config file path using precedence:
// 1. explicit CLI flag value
// 2. RM_CONFIG environment variable
// 3. ./config.toml default
func ResolvePath(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv(ConfigEnvVar)); p != "" {
		return p
	}
	return DefaultConfigPath
}

// Load decodes and strictly validates a TOML configuration file at path.
func Load(path string) (Config, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Config{}, errors.New("config path must not be empty")
	}

	var cfg Config
	md, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return Config{}, fmt.Errorf("load config %q: %w", path, err)
	}

	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return Config{}, fmt.Errorf("config %q contains unknown keys: %s", path, strings.Join(keys, ", "))
	}

	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	cfg.DBPath = strings.TrimSpace(cfg.DBPath)
	cfg.Auth.AccessTTL = strings.TrimSpace(cfg.Auth.AccessTTL)
	cfg.Auth.RefreshTTL = strings.TrimSpace(cfg.Auth.RefreshTTL)
	if cfg.Auth.AccessTTL == "" {
		cfg.Auth.AccessTTL = "15m"
	}
	if cfg.Auth.RefreshTTL == "" {
		cfg.Auth.RefreshTTL = "2h"
	}
	for i := range cfg.Auth.Admins {
		cfg.Auth.Admins[i].Username = strings.TrimSpace(cfg.Auth.Admins[i].Username)
	}
	for i := range cfg.Auth.Users {
		cfg.Auth.Users[i].Username = strings.TrimSpace(cfg.Auth.Users[i].Username)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %q: %w", path, err)
	}

	return cfg, nil
}

// Validate checks that all required fields are present, JWT bounds hold, and usernames do not collide.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr must not be empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return errors.New("db_path must not be empty")
	}
	return c.Auth.Validate()
}
