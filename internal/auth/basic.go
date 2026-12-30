package auth

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/config"
	"resource-manager/internal/model"
)

// Role identifies the authorization level of an authenticated Basic Auth principal.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"

	principalContextKey = "auth.principal"
	basicAuthRealm      = `Basic realm="Resource Manager"`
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

// Middleware enforces two-account HTTP Basic Auth using constant-time credential
// comparisons and attaches the resolved Principal to the Gin context.
func Middleware(cfg config.AuthConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, pass, ok := c.Request.BasicAuth()
		adminMatch := matchCredentials(user, pass, cfg.Admin)
		userMatch := matchCredentials(user, pass, cfg.User)

		if ok && adminMatch {
			c.Set(principalContextKey, Principal{
				Username: cfg.Admin.Username,
				Role:     RoleAdmin,
			})
			c.Next()
			return
		}
		if ok && userMatch {
			c.Set(principalContextKey, Principal{
				Username: cfg.User.Username,
				Role:     RoleUser,
			})
			c.Next()
			return
		}

		c.Header("WWW-Authenticate", basicAuthRealm)
		abortUnauthorized(c)
	}
}

// RequireAdmin restricts a route to authenticated callers holding RoleAdmin.
func RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		p, ok := FromContext(c)
		if !ok {
			c.Header("WWW-Authenticate", basicAuthRealm)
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

func matchCredentials(user, pass string, expected config.Credentials) bool {
	if expected.Username == "" || expected.Password == "" {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(expected.Username))
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(expected.Password))
	return (userOK & passOK) == 1
}

func isAPIPath(c *gin.Context) bool {
	return strings.HasPrefix(c.Request.URL.Path, "/api/")
}

func abortUnauthorized(c *gin.Context) {
	if isAPIPath(c) {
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
