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

package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"resource-manager/internal/config"
)

const testJWTSecret = "unit-test-jwt-secret-key-at-least-32-chars!"

func validJWTAuthConfig() config.AuthConfig {
	return config.AuthConfig{
		JWTSecret:  testJWTSecret,
		AccessTTL:  "15m",
		RefreshTTL: "2h",
		Admins: []config.Credentials{
			{Username: "admin", Password: "admin-secret-password"},
			{Username: "admin2", Password: "admin2-secret-password"},
		},
		Users: []config.Credentials{
			{Username: "user", Password: "user-secret-password"},
			{Username: "user2", Password: "user2-secret-password"},
		},
	}
}

func decodeJWTParts(t *testing.T, token string) (jwtHeader, jwtClaims, string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q has %d segments, want 3", token, len(parts))
	}
	for i, part := range parts {
		if strings.Contains(part, "=") {
			t.Errorf("segment %d contains base64 padding '=': %q", i, part)
		}
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	return hdr, claims, parts[0] + "." + parts[1]
}

func craftRawToken(hdrJSON, payloadJSON string, key []byte) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	signingInput := h + "." + p
	if key == nil {
		return signingInput + "."
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signingInput))
	s := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + s
}

func specSubkey(secret, label string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func TestNewTokenManagerValidation(t *testing.T) {
	t.Run("defaults 15m and 2h when TTLs omitted", func(t *testing.T) {
		cfg := validJWTAuthConfig()
		cfg.AccessTTL = ""
		cfg.RefreshTTL = ""

		tm, err := NewTokenManager(cfg, nil, WithClock(nil))
		if err != nil {
			t.Fatalf("NewTokenManager() unexpected error: %v", err)
		}
		if tm.AccessTTL() != 15*time.Minute {
			t.Errorf("AccessTTL() = %v, want 15m", tm.AccessTTL())
		}
		if tm.RefreshTTL() != 2*time.Hour {
			t.Errorf("RefreshTTL() = %v, want 2h", tm.RefreshTTL())
		}
		if tm.Now().Location() != time.UTC {
			t.Errorf("Now().Location() = %v, want UTC", tm.Now().Location())
		}
	})

	t.Run("custom valid TTLs and boundary values", func(t *testing.T) {
		cases := []struct {
			name        string
			secret      string
			accessTTL   string
			refreshTTL  string
			wantAccess  time.Duration
			wantRefresh time.Duration
		}{
			{
				name:        "exact 32-char secret and max ceilings",
				secret:      strings.Repeat("s", 32),
				accessTTL:   "15m",
				refreshTTL:  "2h",
				wantAccess:  15 * time.Minute,
				wantRefresh: 2 * time.Hour,
			},
			{
				name:        "custom 5m and 30m",
				secret:      testJWTSecret,
				accessTTL:   "5m",
				refreshTTL:  "30m",
				wantAccess:  5 * time.Minute,
				wantRefresh: 30 * time.Minute,
			},
			{
				name:        "equal TTLs at 1s minimum boundary",
				secret:      testJWTSecret,
				accessTTL:   "1s",
				refreshTTL:  "1s",
				wantAccess:  time.Second,
				wantRefresh: time.Second,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := validJWTAuthConfig()
				cfg.JWTSecret = tc.secret
				cfg.AccessTTL = tc.accessTTL
				cfg.RefreshTTL = tc.refreshTTL

				tm, err := NewTokenManager(cfg)
				if err != nil {
					t.Fatalf("NewTokenManager() unexpected error: %v", err)
				}
				if tm.AccessTTL() != tc.wantAccess {
					t.Errorf("AccessTTL() = %v, want %v", tm.AccessTTL(), tc.wantAccess)
				}
				if tm.RefreshTTL() != tc.wantRefresh {
					t.Errorf("RefreshTTL() = %v, want %v", tm.RefreshTTL(), tc.wantRefresh)
				}
			})
		}
	})

	t.Run("trims usernames and preserves passwords across multiple entries", func(t *testing.T) {
		cfg := validJWTAuthConfig()
		cfg.Admins[0].Username = "  ops-admin  "
		cfg.Admins[0].Password = " pass with spaces "
		cfg.Admins[1].Username = "  sec-admin  "
		cfg.Admins[1].Password = " sec pass "
		cfg.Users[0].Username = "  ops-user  "
		cfg.Users[0].Password = " user pass "
		cfg.Users[1].Username = "  qa-user  "
		cfg.Users[1].Password = " qa pass "

		tm, err := NewTokenManager(cfg)
		if err != nil {
			t.Fatalf("NewTokenManager() unexpected error: %v", err)
		}
		for _, tc := range []struct {
			u, p string
			role Role
		}{
			{"ops-admin", " pass with spaces ", RoleAdmin},
			{"sec-admin", " sec pass ", RoleAdmin},
			{"ops-user", " user pass ", RoleUser},
			{"qa-user", " qa pass ", RoleUser},
		} {
			got, ok := tm.Authenticate(tc.u, tc.p)
			if !ok || got.Username != tc.u || got.Role != tc.role {
				t.Errorf("Authenticate(%q) = (%+v, %v), want (%s/%s, true)", tc.u, got, ok, tc.u, tc.role)
			}
		}
	})

	t.Run("admin-only config with zero users succeeds", func(t *testing.T) {
		cfg := validJWTAuthConfig()
		cfg.Users = nil

		tm, err := NewTokenManager(cfg)
		if err != nil {
			t.Fatalf("NewTokenManager(admin-only) unexpected error: %v", err)
		}
		p, ok := tm.Authenticate("admin", "admin-secret-password")
		if !ok || p != (Principal{Username: "admin", Role: RoleAdmin}) {
			t.Fatalf("Authenticate(admin) = (%+v, %v), want (admin/admin, true)", p, ok)
		}
		if _, ok := tm.Authenticate("user", "user-secret-password"); ok {
			t.Errorf("Authenticate(user) unexpectedly succeeded in admin-only manager")
		}
		if _, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser}); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("IssueTokenPair(user) err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("defensive copy isolates TokenManager from caller slice mutation", func(t *testing.T) {
		cfg := validJWTAuthConfig()
		tm, err := NewTokenManager(cfg)
		if err != nil {
			t.Fatalf("NewTokenManager() unexpected error: %v", err)
		}

		// Mutate caller slices after construction.
		cfg.Admins[0].Username = "mutated-admin"
		cfg.Admins[0].Password = "mutated-password"
		cfg.Users[0].Username = "mutated-user"
		cfg.Users[0].Password = "mutated-user-password"

		if p, ok := tm.Authenticate("admin", "admin-secret-password"); !ok || p.Username != "admin" || p.Role != RoleAdmin {
			t.Errorf("original admin should still authenticate after caller slice mutation, got (%+v, %v)", p, ok)
		}
		if _, ok := tm.Authenticate("mutated-admin", "mutated-password"); ok {
			t.Errorf("mutated admin must not authenticate")
		}
		if p, ok := tm.Authenticate("user", "user-secret-password"); !ok || p.Username != "user" || p.Role != RoleUser {
			t.Errorf("original user should still authenticate after caller slice mutation, got (%+v, %v)", p, ok)
		}
		if _, ok := tm.Authenticate("mutated-user", "mutated-user-password"); ok {
			t.Errorf("mutated user must not authenticate")
		}
	})

	t.Run("invalid configurations rejected without leaking secrets", func(t *testing.T) {
		const shortSecret = "SECRET-ONLY-31-CHARS-LONG-12345"
		if len(shortSecret) != 31 {
			t.Fatalf("test setup error: len(shortSecret) = %d, want 31", len(shortSecret))
		}

		cases := []struct {
			name   string
			mutate func(*config.AuthConfig)
			noLeak []string
		}{
			{
				name:   "empty jwt_secret",
				mutate: func(c *config.AuthConfig) { c.JWTSecret = "" },
			},
			{
				name:   "whitespace-only jwt_secret (40 spaces)",
				mutate: func(c *config.AuthConfig) { c.JWTSecret = strings.Repeat(" ", 40) },
			},
			{
				name:   "short jwt_secret (31 chars)",
				mutate: func(c *config.AuthConfig) { c.JWTSecret = shortSecret },
				noLeak: []string{shortSecret},
			},
			{
				name:   "access_ttl exceeds 15m (15m1s)",
				mutate: func(c *config.AuthConfig) { c.AccessTTL = "15m1s" },
			},
			{
				name:   "refresh_ttl exceeds 2h (2h1s)",
				mutate: func(c *config.AuthConfig) { c.RefreshTTL = "2h1s" },
			},
			{
				name:   "access_ttl below 1s (500ms)",
				mutate: func(c *config.AuthConfig) { c.AccessTTL = "500ms" },
			},
			{
				name: "refresh_ttl below 1s (500ms)",
				mutate: func(c *config.AuthConfig) {
					c.AccessTTL = "1s"
					c.RefreshTTL = "500ms"
				},
			},
			{
				name:   "access_ttl zero",
				mutate: func(c *config.AuthConfig) { c.AccessTTL = "0s" },
			},
			{
				name:   "refresh_ttl negative",
				mutate: func(c *config.AuthConfig) { c.RefreshTTL = "-1m" },
			},
			{
				name:   "access_ttl invalid string",
				mutate: func(c *config.AuthConfig) { c.AccessTTL = "invalid" },
			},
			{
				name: "refresh_ttl less than access_ttl",
				mutate: func(c *config.AuthConfig) {
					c.AccessTTL = "10m"
					c.RefreshTTL = "5m"
				},
			},
			{
				name:   "zero admins",
				mutate: func(c *config.AuthConfig) { c.Admins = nil },
			},
			{
				name:   "empty admin[0] username",
				mutate: func(c *config.AuthConfig) { c.Admins[0].Username = "   " },
			},
			{
				name:   "empty admin[1] username",
				mutate: func(c *config.AuthConfig) { c.Admins[1].Username = "" },
			},
			{
				name:   "empty admin[0] password",
				mutate: func(c *config.AuthConfig) { c.Admins[0].Password = "   " },
			},
			{
				name:   "empty admin[1] password",
				mutate: func(c *config.AuthConfig) { c.Admins[1].Password = "\t" },
			},
			{
				name:   "empty user[0] username",
				mutate: func(c *config.AuthConfig) { c.Users[0].Username = "" },
			},
			{
				name:   "empty user[1] username",
				mutate: func(c *config.AuthConfig) { c.Users[1].Username = "  " },
			},
			{
				name:   "empty user[0] password",
				mutate: func(c *config.AuthConfig) { c.Users[0].Password = "\t" },
			},
			{
				name:   "empty user[1] password",
				mutate: func(c *config.AuthConfig) { c.Users[1].Password = "" },
			},
			{
				name: "colliding usernames admin-user exact",
				mutate: func(c *config.AuthConfig) {
					c.Admins[0].Username = "same"
					c.Users[0].Username = "same"
				},
			},
			{
				name: "colliding usernames admin-user with whitespace",
				mutate: func(c *config.AuthConfig) {
					c.Admins[0].Username = "  same  "
					c.Users[1].Username = "same"
				},
			},
			{
				name: "colliding usernames admin-admin with whitespace",
				mutate: func(c *config.AuthConfig) {
					c.Admins[0].Username = "dup"
					c.Admins[1].Username = " dup "
				},
			},
			{
				name: "colliding usernames user-user with whitespace",
				mutate: func(c *config.AuthConfig) {
					c.Users[0].Username = "dup"
					c.Users[1].Username = "\tdup\t"
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := validJWTAuthConfig()
				tc.mutate(&cfg)

				_, err := NewTokenManager(cfg)
				if err == nil {
					t.Fatalf("NewTokenManager() expected error for %s, got nil", tc.name)
				}
				errMsg := err.Error()
				forbidden := []string{testJWTSecret}
				for _, a := range cfg.Admins {
					forbidden = append(forbidden, a.Password)
				}
				for _, u := range cfg.Users {
					forbidden = append(forbidden, u.Password)
				}
				forbidden = append(forbidden, tc.noLeak...)
				for _, secret := range forbidden {
					if strings.TrimSpace(secret) != "" && strings.Contains(errMsg, secret) {
						t.Errorf("error leaked sensitive secret %q: %q", secret, errMsg)
					}
				}
			})
		}
	})
}

func TestTokenManagerAuthenticate(t *testing.T) {
	tm, err := NewTokenManager(validJWTAuthConfig())
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	cases := []struct {
		name     string
		username string
		password string
		wantOK   bool
		want     Principal
	}{
		{
			name:     "valid admin",
			username: "admin",
			password: "admin-secret-password",
			wantOK:   true,
			want:     Principal{Username: "admin", Role: RoleAdmin},
		},
		{
			name:     "valid admin2",
			username: "admin2",
			password: "admin2-secret-password",
			wantOK:   true,
			want:     Principal{Username: "admin2", Role: RoleAdmin},
		},
		{
			name:     "valid user",
			username: "user",
			password: "user-secret-password",
			wantOK:   true,
			want:     Principal{Username: "user", Role: RoleUser},
		},
		{
			name:     "valid user2",
			username: "user2",
			password: "user2-secret-password",
			wantOK:   true,
			want:     Principal{Username: "user2", Role: RoleUser},
		},
		{
			name:     "wrong admin password",
			username: "admin",
			password: "wrong-password",
			wantOK:   false,
		},
		{
			name:     "wrong user password",
			username: "user",
			password: "wrong-password",
			wantOK:   false,
		},
		{
			name:     "unknown username with admin password",
			username: "unknown",
			password: "admin-secret-password",
			wantOK:   false,
		},
		{
			name:     "cross-account admin username with user password",
			username: "admin",
			password: "user-secret-password",
			wantOK:   false,
		},
		{
			name:     "cross-account user username with admin password",
			username: "user",
			password: "admin-secret-password",
			wantOK:   false,
		},
		{
			name:     "same-role cross-account admin with admin2 password",
			username: "admin",
			password: "admin2-secret-password",
			wantOK:   false,
		},
		{
			name:     "same-role cross-account admin2 with admin password",
			username: "admin2",
			password: "admin-secret-password",
			wantOK:   false,
		},
		{
			name:     "same-role cross-account user with user2 password",
			username: "user",
			password: "user2-secret-password",
			wantOK:   false,
		},
		{
			name:     "same-role cross-account user2 with user password",
			username: "user2",
			password: "user-secret-password",
			wantOK:   false,
		},
		{
			name:     "empty username and password",
			username: "",
			password: "",
			wantOK:   false,
		},
		{
			name:     "whitespace-padded username rejected",
			username: " admin ",
			password: "admin-secret-password",
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tm.Authenticate(tc.username, tc.password)
			if ok != tc.wantOK {
				t.Fatalf("Authenticate(%q, ***) ok = %v, want %v", tc.username, ok, tc.wantOK)
			}
			if got != tc.want {
				t.Errorf("Authenticate(%q, ***) = %+v, want %+v", tc.username, got, tc.want)
			}
		})
	}
}

func TestIssueAndVerifyTokenPairHappyPath(t *testing.T) {
	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return baseTime }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	principals := []Principal{
		{Username: "admin", Role: RoleAdmin},
		{Username: "admin2", Role: RoleAdmin},
		{Username: "user", Role: RoleUser},
		{Username: "user2", Role: RoleUser},
	}

	for _, want := range principals {
		t.Run(want.Username+"_"+string(want.Role), func(t *testing.T) {
			pair, err := tm.IssueTokenPair(want)
			if err != nil {
				t.Fatalf("IssueTokenPair(%+v) unexpected error: %v", want, err)
			}
			if pair.ExpiresIn != 900 {
				t.Errorf("ExpiresIn = %d, want 900", pair.ExpiresIn)
			}
			if pair.RefreshExpiresIn != 7200 {
				t.Errorf("RefreshExpiresIn = %d, want 7200", pair.RefreshExpiresIn)
			}
			if pair.AccessToken == "" || pair.RefreshToken == "" {
				t.Fatalf("expected non-empty access and refresh tokens")
			}
			if pair.AccessToken == pair.RefreshToken {
				t.Errorf("access and refresh tokens must be distinct")
			}

			// Verify decoded access JWT header, claims, and domain-separated HMAC-SHA256 signature.
			aHdr, aClaims, aSigningInput := decodeJWTParts(t, pair.AccessToken)
			if aHdr.Alg != "HS256" || aHdr.Typ != "JWT" {
				t.Errorf("access header = %+v, want {Alg:HS256 Typ:JWT}", aHdr)
			}
			if aClaims.Iss != TokenIssuer || aClaims.Sub != want.Username || aClaims.Role != string(want.Role) ||
				aClaims.TokenUse != TokenUseAccess || aClaims.Iat != baseTime.Unix() || aClaims.Exp != baseTime.Unix()+900 {
				t.Errorf("access claims = %+v, unexpected values", aClaims)
			}
			expectedAccessSig := base64.RawURLEncoding.EncodeToString(
				computeHS256(specSubkey(testJWTSecret, "resource-manager:access"), aSigningInput),
			)
			if gotSig := strings.Split(pair.AccessToken, ".")[2]; gotSig != expectedAccessSig {
				t.Errorf("access token signature does not match spec key-separation formula")
			}

			// Verify decoded refresh JWT header, claims, and domain-separated HMAC-SHA256 signature.
			rHdr, rClaims, rSigningInput := decodeJWTParts(t, pair.RefreshToken)
			if rHdr.Alg != "HS256" || rHdr.Typ != "JWT" {
				t.Errorf("refresh header = %+v, want {Alg:HS256 Typ:JWT}", rHdr)
			}
			if rClaims.Iss != TokenIssuer || rClaims.Sub != want.Username || rClaims.Role != string(want.Role) ||
				rClaims.TokenUse != TokenUseRefresh || rClaims.Iat != baseTime.Unix() || rClaims.Exp != baseTime.Unix()+7200 {
				t.Errorf("refresh claims = %+v, unexpected values", rClaims)
			}
			expectedRefreshSig := base64.RawURLEncoding.EncodeToString(
				computeHS256(specSubkey(testJWTSecret, "resource-manager:refresh"), rSigningInput),
			)
			if gotSig := strings.Split(pair.RefreshToken, ".")[2]; gotSig != expectedRefreshSig {
				t.Errorf("refresh token signature does not match spec key-separation formula")
			}

			// VerifyAccessToken and VerifyRefreshToken succeed and return expected Principal.
			gotAccess, err := tm.VerifyAccessToken(pair.AccessToken)
			if err != nil {
				t.Fatalf("VerifyAccessToken unexpected error: %v", err)
			}
			if gotAccess != want {
				t.Errorf("VerifyAccessToken = %+v, want %+v", gotAccess, want)
			}

			gotRefresh, err := tm.VerifyRefreshToken(pair.RefreshToken)
			if err != nil {
				t.Fatalf("VerifyRefreshToken unexpected error: %v", err)
			}
			if gotRefresh != want {
				t.Errorf("VerifyRefreshToken = %+v, want %+v", gotRefresh, want)
			}
		})
	}
}

func TestIssueTokenPairRejectsUnknownPrincipal(t *testing.T) {
	tm, err := NewTokenManager(validJWTAuthConfig())
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	invalidPrincipals := []Principal{
		{},
		{Username: "unknown", Role: RoleAdmin},
		{Username: "unknown", Role: RoleUser},
		{Username: "admin", Role: RoleUser},
		{Username: "admin2", Role: RoleUser},
		{Username: "user", Role: RoleAdmin},
		{Username: "user2", Role: RoleAdmin},
		{Username: "admin", Role: Role("superadmin")},
	}

	for _, p := range invalidPrincipals {
		if _, err := tm.IssueTokenPair(p); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("IssueTokenPair(%+v) err = %v, want ErrInvalidToken", p, err)
		}
	}
}

func TestCrossTokenRejection(t *testing.T) {
	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return baseTime }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	pair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair: %v", err)
	}

	// Access token presented as refresh token must fail (domain-separated signing key mismatch).
	if _, err := tm.VerifyRefreshToken(pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("VerifyRefreshToken(accessToken) err = %v, want ErrInvalidToken", err)
	}

	// Refresh token presented as access token must fail (domain-separated signing key mismatch).
	if _, err := tm.VerifyAccessToken(pair.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("VerifyAccessToken(refreshToken) err = %v, want ErrInvalidToken", err)
	}

	// Defense-in-depth: even if signed with the matching subkey, wrong token_use returns ErrWrongTokenType.
	accessKey := specSubkey(testJWTSecret, "resource-manager:access")
	refreshKey := specSubkey(testJWTSecret, "resource-manager:refresh")
	hdrJSON := `{"alg":"HS256","typ":"JWT"}`

	wrongUseAccessKey, _ := json.Marshal(jwtClaims{
		Iss: TokenIssuer, Sub: "user", Role: "user", TokenUse: TokenUseRefresh,
		Iat: baseTime.Unix(), Exp: baseTime.Unix() + 900,
	})
	tokWrongAccessUse := craftRawToken(hdrJSON, string(wrongUseAccessKey), accessKey)
	if _, err := tm.VerifyAccessToken(tokWrongAccessUse); !errors.Is(err, ErrWrongTokenType) {
		t.Errorf("VerifyAccessToken(wrong token_use) err = %v, want ErrWrongTokenType", err)
	}

	wrongUseRefreshKey, _ := json.Marshal(jwtClaims{
		Iss: TokenIssuer, Sub: "user", Role: "user", TokenUse: TokenUseAccess,
		Iat: baseTime.Unix(), Exp: baseTime.Unix() + 7200,
	})
	tokWrongRefreshUse := craftRawToken(hdrJSON, string(wrongUseRefreshKey), refreshKey)
	if _, err := tm.VerifyRefreshToken(tokWrongRefreshUse); !errors.Is(err, ErrWrongTokenType) {
		t.Errorf("VerifyRefreshToken(wrong token_use) err = %v, want ErrWrongTokenType", err)
	}
}

func TestVerifyTamperingAndAttackVectors(t *testing.T) {
	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return baseTime }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	pair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair: %v", err)
	}
	parts := strings.Split(pair.AccessToken, ".")
	accessKey := specSubkey(testJWTSecret, "resource-manager:access")
	validHdrJSON := `{"alg":"HS256","typ":"JWT"}`
	validClaims := jwtClaims{
		Iss:      TokenIssuer,
		Sub:      "user",
		Role:     "user",
		TokenUse: TokenUseAccess,
		Iat:      baseTime.Unix(),
		Exp:      baseTime.Unix() + 900,
	}
	validClaimsBytes, _ := json.Marshal(validClaims)

	// Escalated payload keeping original signature.
	escalatedClaims := validClaims
	escalatedClaims.Sub = "admin"
	escalatedClaims.Role = "admin"
	escalatedBytes, _ := json.Marshal(escalatedClaims)
	tamperedPayloadTok := parts[0] + "." + base64.RawURLEncoding.EncodeToString(escalatedBytes) + "." + parts[2]

	// Tampered header keeping original signature.
	tamperedHeaderTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"1"}`)) + "." + parts[1] + "." + parts[2]

	// Flipped last char in signature.
	flippedSig := parts[2][:len(parts[2])-1] + "A"
	if flippedSig == parts[2] {
		flippedSig = parts[2][:len(parts[2])-1] + "B"
	}
	tamperedSigTok := parts[0] + "." + parts[1] + "." + flippedSig

	// Non-canonical trailing base64url bits in signature (43-char encoding of 32-byte HMAC
	// has 2 unused trailing bits; flipping bit 0 of the last char would decode identically
	// under non-strict base64, so base64.RawURLEncoding.Strict() must reject it).
	const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastSigChar := parts[2][len(parts[2])-1]
	lastIdx := strings.IndexByte(b64Alphabet, lastSigChar)
	if lastIdx < 0 {
		t.Fatalf("unexpected base64url char %q in signature", lastSigChar)
	}
	nonCanonicalSig := parts[2][:len(parts[2])-1] + string(b64Alphabet[lastIdx^1])
	nonCanonicalSigTok := parts[0] + "." + parts[1] + "." + nonCanonicalSig

	// Padded base64url (non-raw) token.
	paddedHeader := base64.URLEncoding.EncodeToString([]byte(validHdrJSON))
	paddedPayload := base64.URLEncoding.EncodeToString(validClaimsBytes)
	paddedSigningInput := paddedHeader + "." + paddedPayload
	paddedSig := base64.URLEncoding.EncodeToString(computeHS256(accessKey, paddedSigningInput))
	paddedTok := paddedSigningInput + "." + paddedSig

	// Helper to build a token signed with the real access subkey for claim/header validation tests.
	signedWithAccessKey := func(hdr string, mutate func(*jwtClaims)) string {
		c := validClaims
		if mutate != nil {
			mutate(&c)
		}
		b, _ := json.Marshal(c)
		return craftRawToken(hdr, string(b), accessKey)
	}

	// Token signed with a different secret.
	otherCfg := validJWTAuthConfig()
	otherCfg.JWTSecret = "completely-different-jwt-secret-key-32-chars!"
	otherTM, err := NewTokenManager(otherCfg, WithClock(func() time.Time { return baseTime }))
	if err != nil {
		t.Fatalf("NewTokenManager(other): %v", err)
	}
	otherPair, err := otherTM.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("otherTM.IssueTokenPair: %v", err)
	}

	cases := []struct {
		name  string
		token string
	}{
		{name: "modified payload (privilege escalation)", token: tamperedPayloadTok},
		{name: "modified header", token: tamperedHeaderTok},
		{name: "modified signature", token: tamperedSigTok},
		{name: "alg none unsigned", token: craftRawToken(`{"alg":"none","typ":"JWT"}`, string(validClaimsBytes), nil)},
		{name: "alg none with dummy sig", token: craftRawToken(`{"alg":"none","typ":"JWT"}`, string(validClaimsBytes), nil) + "sig"},
		{name: "alg none even if signed with access subkey", token: signedWithAccessKey(`{"alg":"none","typ":"JWT"}`, nil)},
		{name: "alg HS512 signed with access subkey", token: signedWithAccessKey(`{"alg":"HS512","typ":"JWT"}`, nil)},
		{name: "wrong typ signed with access subkey", token: signedWithAccessKey(`{"alg":"HS256","typ":"JWE"}`, nil)},
		{name: "missing typ signed with access subkey", token: signedWithAccessKey(`{"alg":"HS256"}`, nil)},
		{name: "wrong signing secret", token: otherPair.AccessToken},
		{name: "signed with raw jwt_secret without subkey derivation", token: craftRawToken(validHdrJSON, string(validClaimsBytes), []byte(testJWTSecret))},
		{name: "empty token", token: ""},
		{name: "single segment", token: "onlyone"},
		{name: "two segments", token: parts[0] + "." + parts[1]},
		{name: "four segments", token: pair.AccessToken + ".extra"},
		{name: "empty header segment", token: "." + parts[1] + "." + parts[2]},
		{name: "empty payload segment", token: parts[0] + ".." + parts[2]},
		{name: "empty signature segment", token: parts[0] + "." + parts[1] + "."},
		{name: "padded base64url segments", token: paddedTok},
		{name: "non-canonical trailing base64url bits in signature", token: nonCanonicalSigTok},
		{name: "non-base64url characters in signature", token: parts[0] + "." + parts[1] + ".***invalid***"},
		{name: "invalid header JSON signed with access subkey", token: craftRawToken(`{not-json`, string(validClaimsBytes), accessKey)},
		{name: "invalid payload JSON signed with access subkey", token: craftRawToken(validHdrJSON, `{not-json`, accessKey)},
		{name: "future iat > now (+1s)", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Iat = baseTime.Unix() + 1
			c.Exp = baseTime.Unix() + 901
		})},
		{name: "non-positive iat (0)", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Iat = 0
		})},
		{name: "exp <= iat", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Exp = c.Iat
		})},
		{name: "wrong issuer", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Iss = "evil-issuer"
		})},
		{name: "empty issuer", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Iss = ""
		})},
		{name: "mismatched sub/role (user with admin role)", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Sub = "user"
			c.Role = "admin"
		})},
		{name: "mismatched sub/role (admin with user role)", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Sub = "admin"
			c.Role = "user"
		})},
		{name: "unknown sub with admin role", token: signedWithAccessKey(validHdrJSON, func(c *jwtClaims) {
			c.Sub = "ghost"
			c.Role = "admin"
		})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if p, err := tm.VerifyAccessToken(tc.token); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("VerifyAccessToken(%s) = (%+v, %v), want ErrInvalidToken", tc.name, p, err)
			}
		})
	}
}

func TestDeterministicClockExpiry(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	want := Principal{Username: "admin", Role: RoleAdmin}
	pair, err := tm.IssueTokenPair(want)
	if err != nil {
		t.Fatalf("IssueTokenPair: %v", err)
	}

	// Valid at issuance time (t0).
	if got, err := tm.VerifyAccessToken(pair.AccessToken); err != nil || got != want {
		t.Fatalf("at t0: VerifyAccessToken = (%+v, %v), want (%+v, nil)", got, err, want)
	}

	// Still valid 1s before access expiry (t0 + 14m59s).
	now = now.Add(14*time.Minute + 59*time.Second)
	if got, err := tm.VerifyAccessToken(pair.AccessToken); err != nil || got != want {
		t.Fatalf("at exp-1s: VerifyAccessToken = (%+v, %v), want (%+v, nil)", got, err, want)
	}

	// Expired at exact access exp (t0 + 15m).
	now = now.Add(time.Second)
	if _, err := tm.VerifyAccessToken(pair.AccessToken); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("at exact access exp (15m): err = %v, want ErrTokenExpired", err)
	}

	// Refresh token remains valid well past access expiry, up to 1s before refresh exp (t0 + 1h59m59s).
	now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Add(2*time.Hour - time.Second)
	if got, err := tm.VerifyRefreshToken(pair.RefreshToken); err != nil || got != want {
		t.Fatalf("at refresh exp-1s: VerifyRefreshToken = (%+v, %v), want (%+v, nil)", got, err, want)
	}

	// Expired at exact refresh exp (t0 + 2h).
	now = now.Add(time.Second)
	if _, err := tm.VerifyRefreshToken(pair.RefreshToken); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("at exact refresh exp (2h): err = %v, want ErrTokenExpired", err)
	}
}

func TestSlidingRefresh(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := t0
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	want := Principal{Username: "user", Role: RoleUser}
	initial, err := tm.IssueTokenPair(want)
	if err != nil {
		t.Fatalf("IssueTokenPair: %v", err)
	}

	// Advance clock by +1h: access token is expired, refresh token is still valid.
	t1 := t0.Add(time.Hour)
	now = t1

	if _, err := tm.VerifyAccessToken(initial.AccessToken); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("initial access token at +1h: err = %v, want ErrTokenExpired", err)
	}

	gotPrincipal, refreshed, err := tm.Refresh(initial.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh at +1h unexpected error: %v", err)
	}
	if gotPrincipal != want {
		t.Errorf("Refresh principal = %+v, want %+v", gotPrincipal, want)
	}
	if refreshed.ExpiresIn != 900 || refreshed.RefreshExpiresIn != 7200 {
		t.Errorf("refreshed TTLs = (%d, %d), want (900, 7200)", refreshed.ExpiresIn, refreshed.RefreshExpiresIn)
	}

	// Verify fresh access token has exp = t1 + 15m and fresh refresh token has sliding exp = t1 + 2h.
	_, newAccessClaims, _ := decodeJWTParts(t, refreshed.AccessToken)
	if newAccessClaims.Iat != t1.Unix() || newAccessClaims.Exp != t1.Add(15*time.Minute).Unix() {
		t.Errorf("refreshed access claims iat/exp = (%d, %d), want (%d, %d)",
			newAccessClaims.Iat, newAccessClaims.Exp, t1.Unix(), t1.Add(15*time.Minute).Unix())
	}
	_, newRefreshClaims, _ := decodeJWTParts(t, refreshed.RefreshToken)
	if newRefreshClaims.Iat != t1.Unix() || newRefreshClaims.Exp != t1.Add(2*time.Hour).Unix() {
		t.Errorf("refreshed refresh claims iat/exp = (%d, %d), want (%d, %d)",
			newRefreshClaims.Iat, newRefreshClaims.Exp, t1.Unix(), t1.Add(2*time.Hour).Unix())
	}

	// New access token verifies cleanly at t1.
	if p, err := tm.VerifyAccessToken(refreshed.AccessToken); err != nil || p != want {
		t.Fatalf("VerifyAccessToken(refreshed) = (%+v, %v), want (%+v, nil)", p, err, want)
	}

	// Advance clock to t0 + 2h30m: initial refresh token is expired, but sliding refresh token is still valid.
	now = t0.Add(2*time.Hour + 30*time.Minute)
	if _, _, err := tm.Refresh(initial.RefreshToken); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Refresh(expired initial refresh token) err = %v, want ErrTokenExpired", err)
	}
	if p, err := tm.VerifyRefreshToken(refreshed.RefreshToken); err != nil || p != want {
		t.Fatalf("VerifyRefreshToken(sliding) at t0+2h30m = (%+v, %v), want (%+v, nil)", p, err, want)
	}

	// Refresh with an access token must fail.
	if _, _, err := tm.Refresh(refreshed.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Refresh(accessToken) err = %v, want ErrInvalidToken", err)
	}

	// Advance past sliding refresh token expiry (t1 + 2h = t0 + 3h): Refresh fails with ErrTokenExpired.
	now = t1.Add(2 * time.Hour)
	if _, _, err := tm.Refresh(refreshed.RefreshToken); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Refresh(expired sliding token) err = %v, want ErrTokenExpired", err)
	}
}

func TestTokenManagerConcurrencyRace(t *testing.T) {
	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return baseTime }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	const workers = 16
	const iterations = 50
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)

	accounts := []struct {
		user string
		pass string
		role Role
	}{
		{"admin", "admin-secret-password", RoleAdmin},
		{"admin2", "admin2-secret-password", RoleAdmin},
		{"user", "user-secret-password", RoleUser},
		{"user2", "user2-secret-password", RoleUser},
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			acct := accounts[id%len(accounts)]

			for i := 0; i < iterations; i++ {
				p, ok := tm.Authenticate(acct.user, acct.pass)
				if !ok || p.Username != acct.user || p.Role != acct.role {
					errCh <- errors.New("unexpected authenticate failure")
					return
				}
				pair, err := tm.IssueTokenPair(p)
				if err != nil {
					errCh <- err
					return
				}
				gotA, err := tm.VerifyAccessToken(pair.AccessToken)
				if err != nil || gotA != p {
					errCh <- errors.New("verify access failed")
					return
				}
				gotR, refreshed, err := tm.Refresh(pair.RefreshToken)
				if err != nil || gotR != p {
					errCh <- errors.New("refresh failed")
					return
				}
				if gotA2, err := tm.VerifyAccessToken(refreshed.AccessToken); err != nil || gotA2 != p {
					errCh <- errors.New("verify refreshed access failed")
					return
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent TokenManager operation failed: %v", err)
	}
}
