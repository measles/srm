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
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/model"
)

// Role identifies the authorization level of an authenticated JWT principal.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"

	// AccessCookieName is the HttpOnly cookie carrying the short-lived access JWT for the Web UI.
	AccessCookieName = "rm_access_token"
	// RefreshCookieName is the HttpOnly cookie carrying the sliding refresh JWT for the Web UI.
	RefreshCookieName = "rm_refresh_token"

	principalContextKey = "auth.principal"
	bearerAuthRealm     = `Bearer realm="Resource Manager"`
)

// Principal represents the authenticated caller attached to a Gin request context.
type Principal struct {
	Username string
	Role     Role
}

// FromContext retrieves the authenticated Principal from a Gin context.
func FromContext(c *gin.Context) (Principal, bool) {
	v, ok := c.Get(principalContextKey)
	if !ok {
		return Principal{}, false
	}
	p, ok := v.(Principal)
	return p, ok
}

// SetAuthCookies writes the access and refresh JWTs as HttpOnly SameSite=Lax cookies.
func SetAuthCookies(c *gin.Context, pair TokenPair) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     AccessCookieName,
		Value:    pair.AccessToken,
		Path:     "/",
		MaxAge:   int(pair.ExpiresIn),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    pair.RefreshToken,
		Path:     "/",
		MaxAge:   int(pair.RefreshExpiresIn),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearAuthCookies removes both Web UI JWT cookies immediately.
func ClearAuthCookies(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     AccessCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// APIMiddleware authenticates /api/v1/* requests via Authorization: Bearer <access_token>.
func APIMiddleware(tm *TokenManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, ok := extractBearerToken(c.GetHeader("Authorization"))
		if !ok {
			c.Header("WWW-Authenticate", bearerAuthRealm)
			c.AbortWithStatusJSON(http.StatusUnauthorized, model.ErrorResponse{Error: "unauthorized"})
			return
		}

		p, err := tm.VerifyAccessToken(token)
		if err != nil {
			c.Header("WWW-Authenticate", bearerAuthRealm)
			c.AbortWithStatusJSON(http.StatusUnauthorized, model.ErrorResponse{Error: "unauthorized"})
			return
		}

		c.Set(principalContextKey, p)
		c.Next()
	}
}

// ResolveWebPrincipal validates the Web UI JWT cookies on c. If the access cookie is missing
// or expired while a valid refresh cookie is present, it performs a transparent sliding renewal
// and emits updated Set-Cookie headers.
func ResolveWebPrincipal(c *gin.Context, tm *TokenManager) (Principal, bool) {
	if accessTok, err := c.Cookie(AccessCookieName); err == nil && accessTok != "" {
		if p, err := tm.VerifyAccessToken(accessTok); err == nil {
			return p, true
		}
	}

	if refreshTok, err := c.Cookie(RefreshCookieName); err == nil && refreshTok != "" {
		if p, newPair, err := tm.Refresh(refreshTok); err == nil {
			SetAuthCookies(c, newPair)
			return p, true
		}
	}

	return Principal{}, false
}

// WebMiddleware authenticates HTML Web UI requests via HttpOnly JWT cookies with
// transparent sliding renewal. Unauthenticated GET/HEAD requests redirect 303 to /login;
// unauthenticated mutating requests receive 401 Unauthorized.
func WebMiddleware(tm *TokenManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		if p, ok := ResolveWebPrincipal(c, tm); ok {
			c.Set(principalContextKey, p)
			c.Next()
			return
		}

		ClearAuthCookies(c)
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			c.Redirect(http.StatusSeeOther, "/login")
			c.Abort()
			return
		}
		c.Data(http.StatusUnauthorized, "text/plain; charset=utf-8", []byte("unauthorized\n"))
		c.Abort()
	}
}

// RequireAdmin restricts a route to authenticated callers holding RoleAdmin.
func RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		p, ok := FromContext(c)
		if !ok {
			abortUnauthorized(c)
			return
		}
		if p.Role != RoleAdmin {
			abortForbidden(c)
			return
		}
		c.Next()
	}
}

func isAPIPath(c *gin.Context) bool {
	return strings.HasPrefix(c.Request.URL.Path, "/api/")
}

func abortUnauthorized(c *gin.Context) {
	if isAPIPath(c) {
		c.Header("WWW-Authenticate", bearerAuthRealm)
		c.AbortWithStatusJSON(http.StatusUnauthorized, model.ErrorResponse{Error: "unauthorized"})
		return
	}
	c.Data(http.StatusUnauthorized, "text/plain; charset=utf-8", []byte("unauthorized\n"))
	c.Abort()
}

func abortForbidden(c *gin.Context) {
	if isAPIPath(c) {
		c.AbortWithStatusJSON(http.StatusForbidden, model.ErrorResponse{Error: "admin privileges required"})
		return
	}
	c.Data(http.StatusForbidden, "text/plain; charset=utf-8", []byte("forbidden: admin privileges required\n"))
	c.Abort()
}

func extractBearerToken(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 {
		return "", false
	}
	if !strings.EqualFold(fields[0], "Bearer") {
		return "", false
	}
	if fields[1] == "" {
		return "", false
	}
	return fields[1], true
}
