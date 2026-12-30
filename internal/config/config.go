package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	// DefaultConfigPath is the fallback TOML config path when neither flag nor env var is set.
	DefaultConfigPath = "./config.toml"
	// ConfigEnvVar is the environment variable consulted when no -config flag is supplied.
	ConfigEnvVar = "RM_CONFIG"
)

// Credentials holds a username/password pair for HTTP Basic Auth.
type Credentials struct {
	Username string `toml:"username"`
	Password string `toml:"password"`
}

// AuthConfig holds the two distinct role-scoped Basic Auth accounts.
type AuthConfig struct {
	Admin Credentials `toml:"admin"`
	User  Credentials `toml:"user"`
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
	cfg.Auth.Admin.Username = strings.TrimSpace(cfg.Auth.Admin.Username)
	cfg.Auth.User.Username = strings.TrimSpace(cfg.Auth.User.Username)

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %q: %w", path, err)
	}

	return cfg, nil
}

// Validate checks that all required fields are present and usernames do not collide.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr must not be empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return errors.New("db_path must not be empty")
	}
	if strings.TrimSpace(c.Auth.Admin.Username) == "" {
		return errors.New("auth.admin.username must not be empty")
	}
	if strings.TrimSpace(c.Auth.Admin.Password) == "" {
		return errors.New("auth.admin.password must not be empty")
	}
	if strings.TrimSpace(c.Auth.User.Username) == "" {
		return errors.New("auth.user.username must not be empty")
	}
	if strings.TrimSpace(c.Auth.User.Password) == "" {
		return errors.New("auth.user.password must not be empty")
	}
	if strings.TrimSpace(c.Auth.Admin.Username) == strings.TrimSpace(c.Auth.User.Username) {
		return errors.New("auth.admin.username and auth.user.username must be distinct")
	}
	return nil
}
