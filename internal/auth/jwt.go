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
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"resource-manager/internal/config"
)

const (
	TokenIssuer     = "resource-manager"
	TokenUseAccess  = "access"
	TokenUseRefresh = "refresh"

	accessKeyLabel  = "resource-manager:access"
	refreshKeyLabel = "resource-manager:refresh"
)

var (
	ErrInvalidToken   = errors.New("invalid token")
	ErrTokenExpired   = errors.New("token expired")
	ErrWrongTokenType = errors.New("wrong token type")
)

// TokenPair holds a newly minted access JWT and sliding refresh JWT.
type TokenPair struct {
	AccessToken      string
	RefreshToken     string
	ExpiresIn        int64
	RefreshExpiresIn int64
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Role     string `json:"role"`
	TokenUse string `json:"token_use"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// TokenManagerOption configures a TokenManager.
type TokenManagerOption func(*TokenManager)

// WithClock overrides the clock used for JWT issuance and expiration checks.
func WithClock(fn func() time.Time) TokenManagerOption {
	return func(tm *TokenManager) {
		if fn != nil {
			tm.now = fn
		}
	}
}

type account struct {
	creds config.Credentials
	role  Role
}

// TokenManager authenticates configured accounts and issues/verifies stateless HS256 JWTs.
type TokenManager struct {
	accounts   []account
	accessKey  []byte
	refreshKey []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
}

// NewTokenManager validates cfg and constructs a stateless HS256 TokenManager
// with domain-separated access and refresh signing keys.
func NewTokenManager(cfg config.AuthConfig, opts ...TokenManagerOption) (*TokenManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	accessTTL, err := cfg.AccessTokenTTL()
	if err != nil {
		return nil, err
	}
	refreshTTL, err := cfg.RefreshTokenTTL()
	if err != nil {
		return nil, err
	}

	accounts := make([]account, 0, len(cfg.Admins)+len(cfg.Users))
	for _, a := range cfg.Admins {
		accounts = append(accounts, account{
			creds: config.Credentials{
				Username: strings.TrimSpace(a.Username),
				Password: a.Password,
			},
			role: RoleAdmin,
		})
	}
	for _, u := range cfg.Users {
		accounts = append(accounts, account{
			creds: config.Credentials{
				Username: strings.TrimSpace(u.Username),
				Password: u.Password,
			},
			role: RoleUser,
		})
	}

	tm := &TokenManager{
		accounts:   accounts,
		accessKey:  deriveSubkey(cfg.JWTSecret, accessKeyLabel),
		refreshKey: deriveSubkey(cfg.JWTSecret, refreshKeyLabel),
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		now:        func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(tm)
		}
	}
	return tm, nil
}

// Now returns the current UTC time from the manager's clock.
func (tm *TokenManager) Now() time.Time {
	return tm.now().UTC()
}

// AccessTTL returns the configured access token lifetime.
func (tm *TokenManager) AccessTTL() time.Duration {
	return tm.accessTTL
}

// RefreshTTL returns the configured refresh token lifetime.
func (tm *TokenManager) RefreshTTL() time.Duration {
	return tm.refreshTTL
}

// Authenticate verifies username and password against all configured accounts
// using constant-time comparisons without short-circuiting.
func (tm *TokenManager) Authenticate(username, password string) (Principal, bool) {
	var matched Principal
	var ok bool
	for _, acc := range tm.accounts {
		if matchCredentials(username, password, acc.creds) {
			matched = Principal{Username: acc.creds.Username, Role: acc.role}
			ok = true
		}
	}
	return matched, ok
}

// IssueTokenPair mints a fresh access JWT and refresh JWT for a configured principal.
func (tm *TokenManager) IssueTokenPair(p Principal) (TokenPair, error) {
	if !tm.isKnownPrincipal(p) {
		return TokenPair{}, ErrInvalidToken
	}

	iat := tm.Now().Unix()
	accessSec := int64(tm.accessTTL / time.Second)
	refreshSec := int64(tm.refreshTTL / time.Second)

	accessTok, err := signHS256(tm.accessKey, jwtClaims{
		Iss:      TokenIssuer,
		Sub:      p.Username,
		Role:     string(p.Role),
		TokenUse: TokenUseAccess,
		Iat:      iat,
		Exp:      iat + accessSec,
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("sign access token: %w", err)
	}

	refreshTok, err := signHS256(tm.refreshKey, jwtClaims{
		Iss:      TokenIssuer,
		Sub:      p.Username,
		Role:     string(p.Role),
		TokenUse: TokenUseRefresh,
		Iat:      iat,
		Exp:      iat + refreshSec,
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("sign refresh token: %w", err)
	}

	return TokenPair{
		AccessToken:      accessTok,
		RefreshToken:     refreshTok,
		ExpiresIn:        accessSec,
		RefreshExpiresIn: refreshSec,
	}, nil
}

// VerifyAccessToken validates a compact HS256 access JWT and returns its Principal.
func (tm *TokenManager) VerifyAccessToken(token string) (Principal, error) {
	return tm.verify(token, tm.accessKey, TokenUseAccess)
}

// VerifyRefreshToken validates a compact HS256 refresh JWT and returns its Principal.
func (tm *TokenManager) VerifyRefreshToken(token string) (Principal, error) {
	return tm.verify(token, tm.refreshKey, TokenUseRefresh)
}

// Refresh validates a refresh JWT and issues a sliding fresh TokenPair.
func (tm *TokenManager) Refresh(refreshToken string) (Principal, TokenPair, error) {
	p, err := tm.VerifyRefreshToken(refreshToken)
	if err != nil {
		return Principal{}, TokenPair{}, err
	}
	pair, err := tm.IssueTokenPair(p)
	if err != nil {
		return Principal{}, TokenPair{}, err
	}
	return p, pair, nil
}

func (tm *TokenManager) verify(rawToken string, key []byte, expectedUse string) (Principal, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Principal{}, ErrInvalidToken
	}

	strictRawURL := base64.RawURLEncoding.Strict()
	sig, err := strictRawURL.DecodeString(parts[2])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}

	signingInput := parts[0] + "." + parts[1]
	expectedSig := computeHS256(key, signingInput)
	if !hmac.Equal(sig, expectedSig) {
		return Principal{}, ErrInvalidToken
	}

	headerBytes, err := strictRawURL.DecodeString(parts[0])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return Principal{}, ErrInvalidToken
	}
	if hdr.Alg != "HS256" || hdr.Typ != "JWT" {
		return Principal{}, ErrInvalidToken
	}

	payloadBytes, err := strictRawURL.DecodeString(parts[1])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Principal{}, ErrInvalidToken
	}

	if claims.Iss != TokenIssuer {
		return Principal{}, ErrInvalidToken
	}
	if claims.TokenUse != expectedUse {
		return Principal{}, ErrWrongTokenType
	}
	if claims.Iat <= 0 || claims.Exp <= claims.Iat {
		return Principal{}, ErrInvalidToken
	}

	nowUnix := tm.Now().Unix()
	if nowUnix >= claims.Exp {
		return Principal{}, ErrTokenExpired
	}
	if claims.Iat > nowUnix {
		return Principal{}, ErrInvalidToken
	}

	p := Principal{
		Username: claims.Sub,
		Role:     Role(claims.Role),
	}
	if !tm.isKnownPrincipal(p) {
		return Principal{}, ErrInvalidToken
	}
	return p, nil
}

func matchCredentials(user, pass string, expected config.Credentials) bool {
	if expected.Username == "" || expected.Password == "" {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(expected.Username))
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(expected.Password))
	return (userOK & passOK) == 1
}

func (tm *TokenManager) isKnownPrincipal(p Principal) bool {
	var ok bool
	for _, acc := range tm.accounts {
		if subtle.ConstantTimeCompare([]byte(p.Username), []byte(acc.creds.Username)) == 1 && p.Role == acc.role {
			ok = true
		}
	}
	return ok
}

func deriveSubkey(secret, label string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func computeHS256(key []byte, signingInput string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

func signHS256(key []byte, claims jwtClaims) (string, error) {
	headerBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := headerB64 + "." + payloadB64
	sigB64 := base64.RawURLEncoding.EncodeToString(computeHS256(key, signingInput))
	return signingInput + "." + sigB64, nil
}
