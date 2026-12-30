package auth

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/model"
)

const (
	// AccessCookieName is the HttpOnly cookie carrying the short-lived access JWT for the Web UI.
	AccessCookieName = "rm_access_token"
	// RefreshCookieName is the HttpOnly cookie carrying the sliding refresh JWT for the Web UI.
	RefreshCookieName = "rm_refresh_token"

	bearerAuthRealm = `Bearer realm="Resource Manager"`
)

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
