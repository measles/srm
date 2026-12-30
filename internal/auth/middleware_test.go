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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/model"
)

func cookiesByName(resp *http.Response) map[string]*http.Cookie {
	out := make(map[string]*http.Cookie)
	for _, c := range resp.Cookies() {
		out[c.Name] = c
	}
	return out
}

func assertAuthCookieAttrs(t *testing.T, c *http.Cookie, wantName, wantValue string, wantMaxAge int) {
	t.Helper()
	if c == nil {
		t.Fatalf("missing cookie %q", wantName)
	}
	if c.Value != wantValue {
		t.Errorf("cookie %q Value = %q, want %q", wantName, c.Value, wantValue)
	}
	if c.Path != "/" {
		t.Errorf("cookie %q Path = %q, want %q", wantName, c.Path, "/")
	}
	if c.MaxAge != wantMaxAge {
		t.Errorf("cookie %q MaxAge = %d, want %d", wantName, c.MaxAge, wantMaxAge)
	}
	if !c.HttpOnly {
		t.Errorf("cookie %q HttpOnly = false, want true", wantName)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie %q SameSite = %v, want SameSiteLaxMode", wantName, c.SameSite)
	}
}

func TestSetAndClearAuthCookies(t *testing.T) {
	t.Run("SetAuthCookies sets both HttpOnly SameSite=Lax cookies", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		pair := TokenPair{
			AccessToken:      "access-tok-val",
			RefreshToken:     "refresh-tok-val",
			ExpiresIn:        900,
			RefreshExpiresIn: 7200,
		}
		SetAuthCookies(c, pair)

		cookies := cookiesByName(w.Result())
		assertAuthCookieAttrs(t, cookies[AccessCookieName], AccessCookieName, "access-tok-val", 900)
		assertAuthCookieAttrs(t, cookies[RefreshCookieName], RefreshCookieName, "refresh-tok-val", 7200)
	})

	t.Run("ClearAuthCookies clears both cookies with MaxAge=-1", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		ClearAuthCookies(c)

		cookies := cookiesByName(w.Result())
		assertAuthCookieAttrs(t, cookies[AccessCookieName], AccessCookieName, "", -1)
		assertAuthCookieAttrs(t, cookies[RefreshCookieName], RefreshCookieName, "", -1)
	})
}

func TestAPIMiddlewareValidBearer(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	adminPair, err := tm.IssueTokenPair(Principal{Username: "admin", Role: RoleAdmin})
	if err != nil {
		t.Fatalf("IssueTokenPair(admin): %v", err)
	}
	admin2Pair, err := tm.IssueTokenPair(Principal{Username: "admin2", Role: RoleAdmin})
	if err != nil {
		t.Fatalf("IssueTokenPair(admin2): %v", err)
	}
	userPair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair(user): %v", err)
	}
	user2Pair, err := tm.IssueTokenPair(Principal{Username: "user2", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair(user2): %v", err)
	}

	cases := []struct {
		name   string
		header string
		want   Principal
	}{
		{
			name:   "admin Bearer token",
			header: "Bearer " + adminPair.AccessToken,
			want:   Principal{Username: "admin", Role: RoleAdmin},
		},
		{
			name:   "admin2 Bearer token",
			header: "Bearer " + admin2Pair.AccessToken,
			want:   Principal{Username: "admin2", Role: RoleAdmin},
		},
		{
			name:   "user Bearer token",
			header: "Bearer " + userPair.AccessToken,
			want:   Principal{Username: "user", Role: RoleUser},
		},
		{
			name:   "user2 Bearer token",
			header: "Bearer " + user2Pair.AccessToken,
			want:   Principal{Username: "user2", Role: RoleUser},
		},
		{
			name:   "lowercase bearer scheme accepted",
			header: "bearer " + userPair.AccessToken,
			want:   Principal{Username: "user", Role: RoleUser},
		},
		{
			name:   "uppercase BEARER scheme accepted",
			header: "BEARER " + adminPair.AccessToken,
			want:   Principal{Username: "admin", Role: RoleAdmin},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(APIMiddleware(tm))
			var got Principal
			var gotOK bool
			r.GET("/api/v1/resources", func(c *gin.Context) {
				got, gotOK = FromContext(c)
				c.Status(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/api/v1/resources", nil)
			req.Header.Set("Authorization", tc.header)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%q)", w.Code, w.Body.String())
			}
			if !gotOK || got != tc.want {
				t.Errorf("FromContext = (%+v, %v), want (%+v, true)", got, gotOK, tc.want)
			}
		})
	}
}

func TestAPIMiddlewareUnauthorizedCases(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	pair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair: %v", err)
	}

	// Mint an access token at t0 - 15m so it is already expired at `now`.
	expiredNow := now.Add(-15 * time.Minute)
	expiredTM, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return expiredNow }))
	if err != nil {
		t.Fatalf("NewTokenManager(expired): %v", err)
	}
	expiredPair, err := expiredTM.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair(expired): %v", err)
	}

	tokParts := strings.Split(pair.AccessToken, ".")
	flippedSig := "A" + tokParts[2][1:]
	if flippedSig == tokParts[2] {
		flippedSig = "B" + tokParts[2][1:]
	}
	tampered := tokParts[0] + "." + tokParts[1] + "." + flippedSig

	cases := []struct {
		name   string
		header string
	}{
		{name: "missing Authorization header", header: ""},
		{name: "Basic auth header", header: "Basic YWRtaW46YWRtaW4tc2VjcmV0LXBhc3N3b3Jk"},
		{name: "Bearer without token", header: "Bearer"},
		{name: "Bearer with trailing spaces only", header: "Bearer    "},
		{name: "Bearer with extra segments", header: "Bearer a b"},
		{name: "unknown scheme", header: "Token " + pair.AccessToken},
		{name: "bare token without scheme", header: pair.AccessToken},
		{name: "tampered access token", header: "Bearer " + tampered},
		{name: "expired access token", header: "Bearer " + expiredPair.AccessToken},
		{name: "refresh token passed as Bearer", header: "Bearer " + pair.RefreshToken},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handlerCalled := false
			r := gin.New()
			r.Use(APIMiddleware(tm))
			r.GET("/api/v1/resources", func(c *gin.Context) {
				handlerCalled = true
				c.Status(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/api/v1/resources", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if handlerCalled {
				t.Fatalf("downstream handler should not be called on 401")
			}
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
			if got := w.Header().Get("WWW-Authenticate"); got != `Bearer realm="Resource Manager"` {
				t.Errorf("WWW-Authenticate = %q, want %q", got, `Bearer realm="Resource Manager"`)
			}
			var errResp model.ErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("expected JSON ErrorResponse, got %q (err=%v)", w.Body.String(), err)
			}
			if errResp.Error != "unauthorized" {
				t.Errorf("ErrorResponse.Error = %q, want %q", errResp.Error, "unauthorized")
			}
		})
	}
}

func TestWebMiddlewareAndResolveWebPrincipal(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("valid access cookie attaches Principal without re-setting cookies", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}
		want := Principal{Username: "user", Role: RoleUser}
		pair, err := tm.IssueTokenPair(want)
		if err != nil {
			t.Fatalf("IssueTokenPair: %v", err)
		}

		r := gin.New()
		r.Use(WebMiddleware(tm))
		var got Principal
		var gotOK bool
		r.GET("/", func(c *gin.Context) {
			got, gotOK = FromContext(c)
			c.String(http.StatusOK, "dashboard")
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: pair.AccessToken})
		req.AddCookie(&http.Cookie{Name: RefreshCookieName, Value: pair.RefreshToken})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if !gotOK || got != want {
			t.Errorf("FromContext = (%+v, %v), want (%+v, true)", got, gotOK, want)
		}
		if setCookies := w.Result().Cookies(); len(setCookies) != 0 {
			t.Errorf("expected no Set-Cookie headers when access token is still valid, got %d", len(setCookies))
		}
	})

	t.Run("valid access cookies attach distinct principals for multiple admins and users", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}

		for _, want := range []Principal{
			{Username: "admin", Role: RoleAdmin},
			{Username: "admin2", Role: RoleAdmin},
			{Username: "user", Role: RoleUser},
			{Username: "user2", Role: RoleUser},
		} {
			pair, err := tm.IssueTokenPair(want)
			if err != nil {
				t.Fatalf("IssueTokenPair(%+v): %v", want, err)
			}

			r := gin.New()
			r.Use(WebMiddleware(tm))
			var got Principal
			var gotOK bool
			r.GET("/", func(c *gin.Context) {
				got, gotOK = FromContext(c)
				c.String(http.StatusOK, "dashboard")
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: pair.AccessToken})
			req.AddCookie(&http.Cookie{Name: RefreshCookieName, Value: pair.RefreshToken})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("%s: status = %d, want 200", want.Username, w.Code)
			}
			if !gotOK || got != want {
				t.Errorf("%s: FromContext = (%+v, %v), want (%+v, true)", want.Username, got, gotOK, want)
			}
		}
	})

	t.Run("expired access cookie with valid refresh cookie transparently renews and emits both Set-Cookies", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}
		want := Principal{Username: "admin", Role: RoleAdmin}
		initialPair, err := tm.IssueTokenPair(want)
		if err != nil {
			t.Fatalf("IssueTokenPair: %v", err)
		}

		// Advance clock +1h: access token is expired, refresh token is still valid.
		t1 := t0.Add(time.Hour)
		now = t1

		r := gin.New()
		r.Use(WebMiddleware(tm))
		var got Principal
		var gotOK bool
		r.GET("/", func(c *gin.Context) {
			got, gotOK = FromContext(c)
			c.String(http.StatusOK, "renewed")
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: initialPair.AccessToken})
		req.AddCookie(&http.Cookie{Name: RefreshCookieName, Value: initialPair.RefreshToken})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if !gotOK || got != want {
			t.Errorf("FromContext = (%+v, %v), want (%+v, true)", got, gotOK, want)
		}

		cookies := cookiesByName(w.Result())
		ac := cookies[AccessCookieName]
		rc := cookies[RefreshCookieName]
		if ac == nil || rc == nil {
			t.Fatalf("expected both %s and %s Set-Cookie headers, got %v", AccessCookieName, RefreshCookieName, cookies)
		}
		if ac.MaxAge <= 0 || ac.MaxAge > 900 || !ac.HttpOnly || ac.SameSite != http.SameSiteLaxMode || ac.Path != "/" {
			t.Errorf("unexpected renewed access cookie attrs: %+v", ac)
		}
		if rc.MaxAge <= 0 || rc.MaxAge > 7200 || !rc.HttpOnly || rc.SameSite != http.SameSiteLaxMode || rc.Path != "/" {
			t.Errorf("unexpected renewed refresh cookie attrs: %+v", rc)
		}
		if ac.Value == initialPair.AccessToken {
			t.Errorf("expected fresh access token after renewal")
		}
		if rc.Value == initialPair.RefreshToken {
			t.Errorf("expected fresh sliding refresh token after renewal")
		}

		// Verify newly minted cookies are valid tokens with expected sliding expiry.
		if p, err := tm.VerifyAccessToken(ac.Value); err != nil || p != want {
			t.Errorf("VerifyAccessToken(renewed cookie) = (%+v, %v), want (%+v, nil)", p, err, want)
		}
		if p, err := tm.VerifyRefreshToken(rc.Value); err != nil || p != want {
			t.Errorf("VerifyRefreshToken(renewed cookie) = (%+v, %v), want (%+v, nil)", p, err, want)
		}
		_, rcClaims, _ := decodeJWTParts(t, rc.Value)
		if rcClaims.Exp != t1.Add(2*time.Hour).Unix() {
			t.Errorf("renewed refresh cookie exp = %d, want %d (sliding +2h from t1)", rcClaims.Exp, t1.Add(2*time.Hour).Unix())
		}
	})

	t.Run("missing access cookie with valid refresh cookie transparently renews", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}
		want := Principal{Username: "user", Role: RoleUser}
		initialPair, err := tm.IssueTokenPair(want)
		if err != nil {
			t.Fatalf("IssueTokenPair: %v", err)
		}

		now = t0.Add(30 * time.Minute)
		r := gin.New()
		r.Use(WebMiddleware(tm))
		r.POST("/ui/resources/1/book", func(c *gin.Context) {
			p, _ := FromContext(c)
			c.String(http.StatusOK, p.Username)
		})

		req := httptest.NewRequest(http.MethodPost, "/ui/resources/1/book", nil)
		req.AddCookie(&http.Cookie{Name: RefreshCookieName, Value: initialPair.RefreshToken})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK || w.Body.String() != "user" {
			t.Fatalf("status=%d body=%q, want 200 user", w.Code, w.Body.String())
		}
		cookies := cookiesByName(w.Result())
		if cookies[AccessCookieName] == nil || cookies[RefreshCookieName] == nil {
			t.Fatalf("expected both renewed cookies to be set on missing access cookie")
		}
	})

	t.Run("unauthenticated requests clear cookies and redirect GET/HEAD or 401 POST", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}
		pair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
		if err != nil {
			t.Fatalf("IssueTokenPair: %v", err)
		}

		// Advance past refresh expiry (2h).
		now = t0.Add(2 * time.Hour)

		cookieCases := []struct {
			name    string
			cookies []*http.Cookie
		}{
			{name: "no cookies", cookies: nil},
			{
				name: "expired refresh cookie",
				cookies: []*http.Cookie{
					{Name: AccessCookieName, Value: pair.AccessToken},
					{Name: RefreshCookieName, Value: pair.RefreshToken},
				},
			},
			{
				name: "tampered cookies",
				cookies: []*http.Cookie{
					{Name: AccessCookieName, Value: "garbage.tok.en"},
					{Name: RefreshCookieName, Value: "garbage.refresh.tok"},
				},
			},
			{
				name: "access token stuffed in refresh cookie",
				cookies: []*http.Cookie{
					{Name: RefreshCookieName, Value: pair.AccessToken},
				},
			},
		}

		methods := []struct {
			method     string
			path       string
			wantStatus int
			wantLoc    string
		}{
			{method: http.MethodGet, path: "/", wantStatus: http.StatusSeeOther, wantLoc: "/login"},
			{method: http.MethodHead, path: "/", wantStatus: http.StatusSeeOther, wantLoc: "/login"},
			{method: http.MethodPost, path: "/ui/resources", wantStatus: http.StatusUnauthorized, wantLoc: ""},
		}

		for _, cc := range cookieCases {
			for _, m := range methods {
				t.Run(cc.name+"/"+m.method, func(t *testing.T) {
					handlerCalled := false
					r := gin.New()
					r.Use(WebMiddleware(tm))
					r.GET("/", func(c *gin.Context) { handlerCalled = true; c.Status(http.StatusOK) })
					r.HEAD("/", func(c *gin.Context) { handlerCalled = true; c.Status(http.StatusOK) })
					r.POST("/ui/resources", func(c *gin.Context) { handlerCalled = true; c.Status(http.StatusOK) })

					req := httptest.NewRequest(m.method, m.path, nil)
					for _, ck := range cc.cookies {
						req.AddCookie(ck)
					}
					w := httptest.NewRecorder()
					r.ServeHTTP(w, req)

					if handlerCalled {
						t.Fatalf("downstream handler must not be called when unauthenticated")
					}
					if w.Code != m.wantStatus {
						t.Fatalf("status = %d, want %d", w.Code, m.wantStatus)
					}
					if m.wantLoc != "" {
						if loc := w.Header().Get("Location"); loc != m.wantLoc {
							t.Errorf("Location = %q, want %q", loc, m.wantLoc)
						}
					} else {
						if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
							t.Errorf("Content-Type = %q, want text/plain", ct)
						}
						if w.Body.String() != "unauthorized\n" {
							t.Errorf("body = %q, want %q", w.Body.String(), "unauthorized\n")
						}
					}

					cookies := cookiesByName(w.Result())
					assertAuthCookieAttrs(t, cookies[AccessCookieName], AccessCookieName, "", -1)
					assertAuthCookieAttrs(t, cookies[RefreshCookieName], RefreshCookieName, "", -1)
				})
			}
		}
	})

	t.Run("ResolveWebPrincipal direct helper behavior", func(t *testing.T) {
		now := t0
		tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewTokenManager: %v", err)
		}

		// No cookies -> false, no Set-Cookie written.
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/login", nil)
		if p, ok := ResolveWebPrincipal(c, tm); ok || p != (Principal{}) {
			t.Errorf("ResolveWebPrincipal(no cookies) = (%+v, %v), want ({}, false)", p, ok)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("ResolveWebPrincipal(no cookies) should not write Set-Cookie headers")
		}
	})
}

func TestRequireAdminWithJWTMiddlewares(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := t0
	tm, err := NewTokenManager(validJWTAuthConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	adminPair, err := tm.IssueTokenPair(Principal{Username: "admin", Role: RoleAdmin})
	if err != nil {
		t.Fatalf("IssueTokenPair(admin): %v", err)
	}
	admin2Pair, err := tm.IssueTokenPair(Principal{Username: "admin2", Role: RoleAdmin})
	if err != nil {
		t.Fatalf("IssueTokenPair(admin2): %v", err)
	}
	userPair, err := tm.IssueTokenPair(Principal{Username: "user", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair(user): %v", err)
	}
	user2Pair, err := tm.IssueTokenPair(Principal{Username: "user2", Role: RoleUser})
	if err != nil {
		t.Fatalf("IssueTokenPair(user2): %v", err)
	}

	r := gin.New()
	api := r.Group("/api/v1", APIMiddleware(tm))
	api.POST("/resources", RequireAdmin(), func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})
	web := r.Group("/ui", WebMiddleware(tm))
	web.POST("/resources", RequireAdmin(), func(c *gin.Context) {
		c.Status(http.StatusSeeOther)
	})

	t.Run("API admin allowed", func(t *testing.T) {
		for _, tok := range []string{adminPair.AccessToken, admin2Pair.AccessToken} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/resources", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201", w.Code)
			}
		}
	})

	t.Run("API user forbidden with JSON error", func(t *testing.T) {
		for _, tok := range []string{userPair.AccessToken, user2Pair.AccessToken} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/resources", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", w.Code)
			}
			var errResp model.ErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("expected JSON ErrorResponse, got %q", w.Body.String())
			}
			if errResp.Error == "" {
				t.Errorf("expected non-empty error message")
			}
		}
	})

	t.Run("Web admin allowed", func(t *testing.T) {
		for _, tok := range []string{adminPair.AccessToken, admin2Pair.AccessToken} {
			req := httptest.NewRequest(http.MethodPost, "/ui/resources", nil)
			req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: tok})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", w.Code)
			}
		}
	})

	t.Run("Web user forbidden with text/plain error", func(t *testing.T) {
		for _, tok := range []string{userPair.AccessToken, user2Pair.AccessToken} {
			req := httptest.NewRequest(http.MethodPost, "/ui/resources", nil)
			req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: tok})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", w.Code)
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Errorf("Content-Type = %q, want text/plain", ct)
			}
		}
	})

	t.Run("Web admin with expired access cookie transparently renewed before RequireAdmin", func(t *testing.T) {
		now = t0.Add(time.Hour)
		req := httptest.NewRequest(http.MethodPost, "/ui/resources", nil)
		req.AddCookie(&http.Cookie{Name: AccessCookieName, Value: adminPair.AccessToken})
		req.AddCookie(&http.Cookie{Name: RefreshCookieName, Value: adminPair.RefreshToken})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("status = %d, want 303", w.Code)
		}
		cookies := cookiesByName(w.Result())
		if cookies[AccessCookieName] == nil || cookies[RefreshCookieName] == nil {
			t.Errorf("expected renewed Set-Cookie headers for admin after transparent refresh")
		}
	})

	t.Run("RequireAdmin missing principal fallback uses Bearer realm on API and plain 401 on Web", func(t *testing.T) {
		standalone := gin.New()
		standalone.POST("/api/v1/resources", RequireAdmin(), func(c *gin.Context) {
			c.Status(http.StatusCreated)
		})
		standalone.POST("/ui/resources", RequireAdmin(), func(c *gin.Context) {
			c.Status(http.StatusSeeOther)
		})

		apiReq := httptest.NewRequest(http.MethodPost, "/api/v1/resources", nil)
		apiW := httptest.NewRecorder()
		standalone.ServeHTTP(apiW, apiReq)
		if apiW.Code != http.StatusUnauthorized {
			t.Fatalf("API status = %d, want 401", apiW.Code)
		}
		if got := apiW.Header().Get("WWW-Authenticate"); got != `Bearer realm="Resource Manager"` {
			t.Errorf("API WWW-Authenticate = %q, want %q", got, `Bearer realm="Resource Manager"`)
		}
		var errResp model.ErrorResponse
		if err := json.Unmarshal(apiW.Body.Bytes(), &errResp); err != nil || errResp.Error != "unauthorized" {
			t.Errorf("API body = %q, want JSON unauthorized", apiW.Body.String())
		}

		webReq := httptest.NewRequest(http.MethodPost, "/ui/resources", nil)
		webW := httptest.NewRecorder()
		standalone.ServeHTTP(webW, webReq)
		if webW.Code != http.StatusUnauthorized {
			t.Fatalf("Web status = %d, want 401", webW.Code)
		}
		if got := webW.Header().Get("WWW-Authenticate"); got != "" {
			t.Errorf("Web WWW-Authenticate = %q, want empty", got)
		}
		if ct := webW.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("Web Content-Type = %q, want text/plain", ct)
		}
	})
}
