package auth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/config"
	"resource-manager/internal/model"
)

const (
	testAdminUser = "admin"
	testAdminPass = "SUP3R-S3CR3T-ADMIN-PASS"
	testUserUser  = "user"
	testUserPass  = "SUP3R-S3CR3T-USER-PASS"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func testAuthConfig() config.AuthConfig {
	return config.AuthConfig{
		Admin: config.Credentials{Username: testAdminUser, Password: testAdminPass},
		User:  config.Credentials{Username: testUserUser, Password: testUserPass},
	}
}

func assertNoSecretLeak(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	body := rec.Body.String()
	for _, secret := range []string{testAdminPass, testUserPass} {
		if strings.Contains(body, secret) {
			t.Errorf("response body leaked plaintext password")
		}
		for k, vals := range rec.Header() {
			for _, v := range vals {
				if strings.Contains(v, secret) {
					t.Errorf("response header %q leaked plaintext password", k)
				}
			}
		}
	}
}

func TestMiddlewareValidCredentials(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		username string
		password string
		wantRole Role
	}{
		{name: "admin on api", path: "/api/v1/resources", username: testAdminUser, password: testAdminPass, wantRole: RoleAdmin},
		{name: "user on api", path: "/api/v1/resources", username: testUserUser, password: testUserPass, wantRole: RoleUser},
		{name: "admin on ui root", path: "/", username: testAdminUser, password: testAdminPass, wantRole: RoleAdmin},
		{name: "user on ui action", path: "/ui/resources", username: testUserUser, password: testUserPass, wantRole: RoleUser},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(Middleware(testAuthConfig()))

			var gotPrincipal Principal
			var gotOK bool
			called := false
			handler := func(c *gin.Context) {
				called = true
				gotPrincipal, gotOK = FromContext(c)
				c.Status(http.StatusOK)
			}
			r.GET(tc.path, handler)

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.SetBasicAuth(tc.username, tc.password)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, http.StatusOK, rec.Body.String())
			}
			if !called {
				t.Fatal("downstream handler was not called")
			}
			if !gotOK {
				t.Fatal("FromContext() returned ok=false, want true")
			}
			if gotPrincipal.Username != tc.username || gotPrincipal.Role != tc.wantRole {
				t.Errorf("Principal = %+v, want {Username:%q Role:%q}", gotPrincipal, tc.username, tc.wantRole)
			}
			assertNoSecretLeak(t, rec)
		})
	}
}

func TestMiddlewareUnauthorizedCases(t *testing.T) {
	paths := []struct {
		name  string
		path  string
		isAPI bool
	}{
		{name: "api path", path: "/api/v1/resources", isAPI: true},
		{name: "ui root path", path: "/", isAPI: false},
		{name: "ui action path", path: "/ui/resources", isAPI: false},
	}

	authInputs := []struct {
		name       string
		authHeader string
	}{
		{name: "missing header", authHeader: ""},
		{name: "bearer scheme", authHeader: "Bearer some-token"},
		{name: "malformed base64", authHeader: "Basic !!!not-base64!!!"},
		{name: "missing colon", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte("adminonly"))},
		{name: "empty credentials", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(":"))},
		{name: "wrong username with admin pass", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte("other:" + testAdminPass))},
		{name: "wrong password with admin user", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(testAdminUser + ":wrong-pass"))},
		{name: "wrong password with user user", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(testUserUser + ":wrong-pass"))},
		{name: "cross pair admin user with user pass", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(testAdminUser + ":" + testUserPass))},
		{name: "cross pair user user with admin pass", authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(testUserUser + ":" + testAdminPass))},
	}

	for _, p := range paths {
		for _, tc := range authInputs {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				r := gin.New()
				r.Use(Middleware(testAuthConfig()))

				called := false
				r.GET(p.path, func(c *gin.Context) {
					called = true
					c.Status(http.StatusOK)
				})

				req := httptest.NewRequest(http.MethodGet, p.path, nil)
				if tc.authHeader != "" {
					req.Header.Set("Authorization", tc.authHeader)
				}
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)

				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
				}
				if called {
					t.Fatal("downstream handler was called despite failed auth")
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != basicAuthRealm {
					t.Errorf("WWW-Authenticate = %q, want %q", got, basicAuthRealm)
				}

				if p.isAPI {
					if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
						t.Errorf("Content-Type = %q, want application/json", ct)
					}
					var errResp model.ErrorResponse
					if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
						t.Fatalf("invalid JSON error body %q: %v", rec.Body.String(), err)
					}
					if errResp.Error == "" {
						t.Error("expected non-empty JSON error message")
					}
				} else {
					if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
						t.Errorf("Content-Type = %q, want text/plain", ct)
					}
					if strings.TrimSpace(rec.Body.String()) == "" {
						t.Error("expected non-empty plain-text unauthorized body")
					}
				}
				assertNoSecretLeak(t, rec)
			})
		}
	}
}

func TestRequireAdmin(t *testing.T) {
	paths := []struct {
		name  string
		path  string
		isAPI bool
	}{
		{name: "api path", path: "/api/v1/resources", isAPI: true},
		{name: "ui path", path: "/ui/resources", isAPI: false},
	}

	for _, p := range paths {
		t.Run(p.name+"/allows admin", func(t *testing.T) {
			r := gin.New()
			r.Use(Middleware(testAuthConfig()))
			called := false
			r.POST(p.path, RequireAdmin(), func(c *gin.Context) {
				called = true
				c.Status(http.StatusCreated)
			})

			req := httptest.NewRequest(http.MethodPost, p.path, nil)
			req.SetBasicAuth(testAdminUser, testAdminPass)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
			}
			if !called {
				t.Fatal("admin handler was not called")
			}
			assertNoSecretLeak(t, rec)
		})

		t.Run(p.name+"/forbids user with 403", func(t *testing.T) {
			r := gin.New()
			r.Use(Middleware(testAuthConfig()))
			called := false
			r.POST(p.path, RequireAdmin(), func(c *gin.Context) {
				called = true
				c.Status(http.StatusCreated)
			})

			req := httptest.NewRequest(http.MethodPost, p.path, nil)
			req.SetBasicAuth(testUserUser, testUserPass)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if called {
				t.Fatal("admin handler was called for non-admin user")
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != "" {
				t.Errorf("403 response should not set WWW-Authenticate, got %q", got)
			}

			if p.isAPI {
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Errorf("Content-Type = %q, want application/json", ct)
				}
				var errResp model.ErrorResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
					t.Fatalf("invalid JSON error body %q: %v", rec.Body.String(), err)
				}
				if errResp.Error == "" {
					t.Error("expected non-empty JSON error message")
				}
			} else {
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
					t.Errorf("Content-Type = %q, want text/plain", ct)
				}
				if strings.TrimSpace(rec.Body.String()) == "" {
					t.Error("expected non-empty plain-text forbidden body")
				}
			}
			assertNoSecretLeak(t, rec)
		})

		t.Run(p.name+"/missing principal fails closed with 401", func(t *testing.T) {
			r := gin.New()
			called := false
			r.POST(p.path, RequireAdmin(), func(c *gin.Context) {
				called = true
				c.Status(http.StatusCreated)
			})

			req := httptest.NewRequest(http.MethodPost, p.path, nil)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if called {
				t.Fatal("handler was called without Principal in context")
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != basicAuthRealm {
				t.Errorf("WWW-Authenticate = %q, want %q", got, basicAuthRealm)
			}
		})
	}
}

func TestEmptyConfiguredCredentialsFailClosed(t *testing.T) {
	configs := []struct {
		name string
		cfg  config.AuthConfig
		user string
		pass string
	}{
		{
			name: "both empty creds with empty basic auth",
			cfg:  config.AuthConfig{},
			user: "",
			pass: "",
		},
		{
			name: "admin empty password fails closed",
			cfg: config.AuthConfig{
				Admin: config.Credentials{Username: "admin", Password: ""},
				User:  config.Credentials{Username: "user", Password: "pw"},
			},
			user: "admin",
			pass: "",
		},
		{
			name: "user empty username fails closed",
			cfg: config.AuthConfig{
				Admin: config.Credentials{Username: "admin", Password: "pw"},
				User:  config.Credentials{Username: "", Password: "pw"},
			},
			user: "",
			pass: "pw",
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(Middleware(tc.cfg))
			called := false
			r.GET("/api/v1/resources", func(c *gin.Context) {
				called = true
				c.Status(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/api/v1/resources", nil)
			req.SetBasicAuth(tc.user, tc.pass)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if called {
				t.Fatal("handler was called when configured credentials were empty")
			}
		})
	}
}

func TestFromContextMissingOrWrongType(t *testing.T) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)

	if p, ok := FromContext(c); ok || p != (Principal{}) {
		t.Errorf("FromContext(empty) = (%+v, %v), want (zero, false)", p, ok)
	}

	c.Set(principalContextKey, "not-a-principal")
	if p, ok := FromContext(c); ok || p != (Principal{}) {
		t.Errorf("FromContext(wrong type) = (%+v, %v), want (zero, false)", p, ok)
	}
}

func TestMiddlewareConcurrentRequests(t *testing.T) {
	r := gin.New()
	r.Use(Middleware(testAuthConfig()))
	r.GET("/api/v1/me", func(c *gin.Context) {
		p, ok := FromContext(c)
		if !ok {
			c.Status(http.StatusInternalServerError)
			return
		}
		c.String(http.StatusOK, string(p.Role))
	})

	const workers = 15
	var wg sync.WaitGroup
	errCh := make(chan string, workers)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
			var wantCode int
			var wantBody string
			switch i % 3 {
			case 0:
				req.SetBasicAuth(testAdminUser, testAdminPass)
				wantCode = http.StatusOK
				wantBody = string(RoleAdmin)
			case 1:
				req.SetBasicAuth(testUserUser, testUserPass)
				wantCode = http.StatusOK
				wantBody = string(RoleUser)
			default:
				req.SetBasicAuth(testUserUser, "bad-pass")
				wantCode = http.StatusUnauthorized
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != wantCode {
				errCh <- "unexpected status code"
				return
			}
			if wantBody != "" && rec.Body.String() != wantBody {
				errCh <- "unexpected role body"
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}
}
