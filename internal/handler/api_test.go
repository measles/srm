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

package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/auth"
	"resource-manager/internal/config"
	"resource-manager/internal/model"
	"resource-manager/internal/store"
)

const (
	apiAdminUser  = "admin"
	apiAdminPass  = "admin-secret-pw"
	apiAdmin2User = "admin2"
	apiAdmin2Pass = "admin2-secret-pw"
	apiUserUser   = "user"
	apiUserPass   = "user-secret-pw"
	apiUser2User  = "user2"
	apiUser2Pass  = "user2-secret-pw"
	apiJWTSecret  = "handler-test-jwt-secret-key-at-least-32-chars!"
)

func init() {
	gin.SetMode(gin.TestMode)
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock {
	return &testClock{now: t.UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testEnv struct {
	router *gin.Engine
	store  *store.SQLiteStore
	tokens *auth.TokenManager
	clock  *testClock
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := newTestClock(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "api_test.db")
	st, err := store.Open(dbPath, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open() error: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	authCfg := config.AuthConfig{
		JWTSecret:  apiJWTSecret,
		AccessTTL:  "15m",
		RefreshTTL: "2h",
		Admins: []config.Credentials{
			{Username: apiAdminUser, Password: apiAdminPass},
			{Username: apiAdmin2User, Password: apiAdmin2Pass},
		},
		Users: []config.Credentials{
			{Username: apiUserUser, Password: apiUserPass},
			{Username: apiUser2User, Password: apiUser2Pass},
		},
	}
	tm, err := auth.NewTokenManager(authCfg, auth.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("auth.NewTokenManager() error: %v", err)
	}

	return &testEnv{
		router: NewRouter(st, tm),
		store:  st,
		tokens: tm,
		clock:  clk,
	}
}

func (e *testEnv) doJSONWithAuthHeader(method, path, body, authHeader string) *httptest.ResponseRecorder {
	var bodyReader *bytes.Buffer
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	} else {
		bodyReader = bytes.NewBuffer(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) doJSONBearer(method, path, body, bearerToken string) *httptest.ResponseRecorder {
	header := ""
	if bearerToken != "" {
		header = "Bearer " + bearerToken
	}
	return e.doJSONWithAuthHeader(method, path, body, header)
}

func (e *testEnv) loginAPI(t *testing.T, username, password string) model.TokenResponse {
	t.Helper()
	payload, err := json.Marshal(model.LoginRequest{Username: username, Password: password})
	if err != nil {
		t.Fatalf("marshal login request: %v", err)
	}
	rec := e.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/login", string(payload), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login (%s) status = %d, want 200 (body=%q)", username, rec.Code, rec.Body.String())
	}
	var resp model.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal TokenResponse: %v", err)
	}
	return resp
}

func decodeErrorResponse(t *testing.T, rec *httptest.ResponseRecorder) model.ErrorResponse {
	t.Helper()
	var resp model.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("expected valid JSON ErrorResponse, got %q: %v", rec.Body.String(), err)
	}
	if resp.Error == "" {
		t.Errorf("expected non-empty error message in %q", rec.Body.String())
	}
	return resp
}

func decodeResource(t *testing.T, rec *httptest.ResponseRecorder) model.Resource {
	t.Helper()
	var res model.Resource
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("expected valid JSON Resource, got %q: %v", rec.Body.String(), err)
	}
	return res
}

func TestHealthEndpoint(t *testing.T) {
	env := newTestEnv(t)

	// Public GET /health without auth returns 200 {"status":"ok"}.
	rec := env.doJSONWithAuthHeader(http.MethodGet, "/health", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health status = %d, want %d (body=%q)", rec.Code, http.StatusOK, rec.Body.String())
	}
	var okBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &okBody); err != nil {
		t.Fatalf("unmarshal /health body: %v", err)
	}
	if okBody["status"] != "ok" {
		t.Errorf("/health status field = %q, want %q", okBody["status"], "ok")
	}

	// Closing DB causes GET /health to return 503 {"error":"database unavailable"}.
	if err := env.store.Close(); err != nil {
		t.Fatalf("store.Close() error: %v", err)
	}
	recDown := env.doJSONWithAuthHeader(http.MethodGet, "/health", "", "")
	if recDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health (DB closed) status = %d, want %d (body=%q)", recDown.Code, http.StatusServiceUnavailable, recDown.Body.String())
	}
	errResp := decodeErrorResponse(t, recDown)
	if errResp.Error != "database unavailable" {
		t.Errorf("error = %q, want %q", errResp.Error, "database unavailable")
	}
}

func TestAPIAuthLoginAndRefresh(t *testing.T) {
	env := newTestEnv(t)

	// Login validation errors -> 400 + Cache-Control: no-store.
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "empty body", body: ""},
		{name: "malformed JSON", body: "{bad"},
		{name: "missing username", body: `{"password":"admin-secret-pw"}`},
		{name: "whitespace username", body: `{"username":"   ","password":"admin-secret-pw"}`},
		{name: "missing password", body: `{"username":"admin"}`},
	} {
		t.Run("login 400 "+tc.name, func(t *testing.T) {
			rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/login", tc.body, "")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%q)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			decodeErrorResponse(t, rec)
		})
	}

	// Login invalid credentials -> 401 + Cache-Control: no-store, no password leak.
	for _, tc := range []struct {
		name string
		user string
		pass string
	}{
		{name: "wrong admin password", user: apiAdminUser, pass: "wrong-pw"},
		{name: "unknown user", user: "ghost", pass: apiAdminPass},
		{name: "cross-account pair", user: apiAdminUser, pass: apiUserPass},
	} {
		t.Run("login 401 "+tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(model.LoginRequest{Username: tc.user, Password: tc.pass})
			rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/login", string(payload), "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 (body=%q)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if strings.Contains(rec.Body.String(), tc.pass) || strings.Contains(rec.Body.String(), apiJWTSecret) {
				t.Errorf("401 response leaked sensitive value: %q", rec.Body.String())
			}
			decodeErrorResponse(t, rec)
		})
	}

	// Successful login returns 200 + Cache-Control: no-store + Bearer JWT pair.
	loginPayload, _ := json.Marshal(model.LoginRequest{Username: apiUserUser, Password: apiUserPass})
	loginRec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/login", string(loginPayload), "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (body=%q)", loginRec.Code, loginRec.Body.String())
	}
	if got := loginRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("login Cache-Control = %q, want no-store", got)
	}
	var initial model.TokenResponse
	if err := json.Unmarshal(loginRec.Body.Bytes(), &initial); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}
	if initial.TokenType != "Bearer" || initial.ExpiresIn != 900 || initial.RefreshExpiresIn != 7200 {
		t.Fatalf("unexpected token metadata: %+v", initial)
	}
	if initial.AccessToken == "" || initial.RefreshToken == "" || initial.AccessToken == initial.RefreshToken {
		t.Fatalf("expected distinct non-empty access and refresh tokens")
	}

	// Refresh validation errors -> 400 + Cache-Control: no-store.
	for _, badBody := range []string{"", "{bad", `{}`, `{"refresh_token":"   "}`} {
		rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", badBody, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("refresh body=%q status = %d, want 400", badBody, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("refresh 400 Cache-Control = %q, want no-store", got)
		}
		decodeErrorResponse(t, rec)
	}

	// Refresh rejects access token and tampered token -> 401.
	for _, badTok := range []string{initial.AccessToken, "tampered.jwt.token"} {
		body, _ := json.Marshal(model.RefreshRequest{RefreshToken: badTok})
		rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", string(body), "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("refresh bad token status = %d, want 401", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("refresh 401 Cache-Control = %q, want no-store", got)
		}
		decodeErrorResponse(t, rec)
	}

	// Advance clock by 15m: access token expires (401), refresh succeeds with sliding pair!
	env.clock.Advance(15 * time.Minute)
	if rec := env.doJSONBearer(http.MethodGet, "/api/v1/resources", "", initial.AccessToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired access token status = %d, want 401", rec.Code)
	}

	refreshBody, _ := json.Marshal(model.RefreshRequest{RefreshToken: initial.RefreshToken})
	refRec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", string(refreshBody), "")
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/refresh status = %d, want 200 (body=%q)", refRec.Code, refRec.Body.String())
	}
	if got := refRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("refresh 200 Cache-Control = %q, want no-store", got)
	}
	var refreshed model.TokenResponse
	if err := json.Unmarshal(refRec.Body.Bytes(), &refreshed); err != nil {
		t.Fatalf("unmarshal refresh response: %v", err)
	}
	if refreshed.TokenType != "Bearer" || refreshed.ExpiresIn != 900 || refreshed.RefreshExpiresIn != 7200 {
		t.Errorf("refreshed metadata = %+v, unexpected", refreshed)
	}
	if rec := env.doJSONBearer(http.MethodGet, "/api/v1/resources", "", refreshed.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("refreshed access token GET /api/v1/resources status = %d, want 200", rec.Code)
	}

	// Advance another 1h45m (t0 + 2h00m): original refresh token is expired (401),
	// while the sliding refresh token (issued at t0+15m, expires t0+2h15m) is still valid!
	env.clock.Advance(1*time.Hour + 45*time.Minute)
	if rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", string(refreshBody), ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired original refresh token status = %d, want 401", rec.Code)
	}
	slidingBody, _ := json.Marshal(model.RefreshRequest{RefreshToken: refreshed.RefreshToken})
	if rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", string(slidingBody), ""); rec.Code != http.StatusOK {
		t.Fatalf("sliding refresh token at t0+2h status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	// Advance past sliding refresh expiry (t0 + 2h15m): sliding token now returns 401.
	env.clock.Advance(15 * time.Minute)
	if rec := env.doJSONWithAuthHeader(http.MethodPost, "/api/v1/auth/refresh", string(slidingBody), ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired sliding refresh token status = %d, want 401", rec.Code)
	}
}

func TestAPIRequiresAuthentication(t *testing.T) {
	env := newTestEnv(t)
	userTok := env.loginAPI(t, apiUserUser, apiUserPass)
	basicHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte(apiAdminUser+":"+apiAdminPass))

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/resources", ""},
		{http.MethodGet, "/api/v1/resources/1", ""},
		{http.MethodPost, "/api/v1/resources", `{"name":"Node 1"}`},
		{http.MethodPut, "/api/v1/resources/1", `{"name":"Node 1"}`},
		{http.MethodDelete, "/api/v1/resources/1", ""},
		{http.MethodPost, "/api/v1/resources/1/book", `{"duration":"1h"}`},
		{http.MethodPost, "/api/v1/resources/1/release", ""},
	}

	authCases := []struct {
		name   string
		header string
	}{
		{name: "no auth", header: ""},
		{name: "obsolete Basic auth rejected", header: basicHeader},
		{name: "invalid Bearer token", header: "Bearer invalid.jwt.token"},
		{name: "refresh token passed as Bearer", header: "Bearer " + userTok.RefreshToken},
	}

	for _, ep := range endpoints {
		for _, ac := range authCases {
			t.Run(ac.name+" "+ep.method+" "+ep.path, func(t *testing.T) {
				rec := env.doJSONWithAuthHeader(ep.method, ep.path, ep.body, ac.header)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer realm="Resource Manager"` {
					t.Errorf("WWW-Authenticate = %q, want %q", got, `Bearer realm="Resource Manager"`)
				}
				errResp := decodeErrorResponse(t, rec)
				if errResp.Error != "unauthorized" {
					t.Errorf("error = %q, want %q", errResp.Error, "unauthorized")
				}
			})
		}
	}
}

func TestAdminCRUDLifecycleAndUserRBAC(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	// Empty list returns non-null JSON array [] for both user and admin.
	for name, tok := range map[string]string{"admin": adminTok, "user": userTok} {
		rec := env.doJSONBearer(http.MethodGet, "/api/v1/resources", "", tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/resources (%s) status = %d, want 200", name, rec.Code)
		}
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("empty list body = %q, want \"[]\"", rec.Body.String())
		}
	}

	// Non-admin cannot POST create -> 403.
	rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Server A"}`, userTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user POST create status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin POST create -> 201, booking field omitted in raw JSON.
	rec = env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"  Staging Server A  ","description":"Lab rack 2"}`, adminTok)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST create status = %d, want 201 (body=%q)", rec.Code, rec.Body.String())
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("unmarshal raw map: %v", err)
	}
	if _, hasBooking := rawMap["booking"]; hasBooking {
		t.Errorf("available resource JSON must omit booking field, got %s", rec.Body.String())
	}
	created := decodeResource(t, rec)
	if created.ID <= 0 || created.Name != "Staging Server A" || created.Description != "Lab rack 2" || created.State != model.StateAvailable {
		t.Fatalf("created = %+v, unexpected fields", created)
	}

	idPath := fmt.Sprintf("/api/v1/resources/%d", created.ID)

	// Both admin and user can GET list and GET by ID.
	for name, tok := range map[string]string{"admin": adminTok, "user": userTok} {
		listRec := env.doJSONBearer(http.MethodGet, "/api/v1/resources", "", tok)
		if listRec.Code != http.StatusOK {
			t.Fatalf("GET list (%s) status = %d, want 200", name, listRec.Code)
		}
		var list []model.Resource
		if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
			t.Fatalf("unmarshal list: %v", err)
		}
		if len(list) != 1 || list[0].ID != created.ID {
			t.Fatalf("list = %+v, want 1 item with ID %d", list, created.ID)
		}

		getRec := env.doJSONBearer(http.MethodGet, idPath, "", tok)
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET by id (%s) status = %d, want 200", name, getRec.Code)
		}
		got := decodeResource(t, getRec)
		if got.ID != created.ID || got.Name != created.Name {
			t.Errorf("GET by id = %+v, want %+v", got, created)
		}
	}

	// Non-admin cannot PUT update -> 403.
	rec = env.doJSONBearer(http.MethodPut, idPath, `{"name":"Hacked","description":"nope"}`, userTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user PUT update status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin PUT update -> 200.
	env.clock.Advance(5 * time.Minute)
	rec = env.doJSONBearer(http.MethodPut, idPath, `{"name":"Staging Server A2","description":"Rack 3"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT update status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	updated := decodeResource(t, rec)
	if updated.Name != "Staging Server A2" || updated.Description != "Rack 3" {
		t.Errorf("updated = %+v, want Staging Server A2 / Rack 3", updated)
	}

	// Non-admin cannot DELETE -> 403.
	rec = env.doJSONBearer(http.MethodDelete, idPath, "", userTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user DELETE status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin DELETE -> 204 No Content with empty body.
	rec = env.doJSONBearer(http.MethodDelete, idPath, "", adminTok)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE status = %d, want 204 (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Errorf("204 DELETE body = %q, want empty", rec.Body.String())
	}

	// Deleted resource returns 404.
	rec = env.doJSONBearer(http.MethodGet, idPath, "", adminTok)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted resource status = %d, want 404", rec.Code)
	}
	decodeErrorResponse(t, rec)
}

func TestAPIValidationAndStatusMatrix(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	// Seed two resources.
	r1 := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Alpha","description":"one"}`, adminTok))
	r2 := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Beta","description":"two"}`, adminTok))

	// Invalid / non-positive IDs -> 400 across all :id routes.
	for _, badID := range []string{"abc", "0", "-7"} {
		for _, ep := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/api/v1/resources/" + badID, ""},
			{http.MethodPut, "/api/v1/resources/" + badID, `{"name":"Valid"}`},
			{http.MethodDelete, "/api/v1/resources/" + badID, ""},
			{http.MethodPost, "/api/v1/resources/" + badID + "/book", `{"duration":"1h"}`},
			{http.MethodPost, "/api/v1/resources/" + badID + "/release", ""},
		} {
			rec := env.doJSONBearer(ep.method, ep.path, ep.body, adminTok)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s %s status = %d, want 400", ep.method, ep.path, rec.Code)
			}
			decodeErrorResponse(t, rec)
		}
	}

	// Unknown ID -> 404 across all :id routes.
	for _, ep := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/resources/999", ""},
		{http.MethodPut, "/api/v1/resources/999", `{"name":"Valid"}`},
		{http.MethodDelete, "/api/v1/resources/999", ""},
		{http.MethodPost, "/api/v1/resources/999/book", `{"duration":"1h"}`},
		{http.MethodPost, "/api/v1/resources/999/release", ""},
	} {
		rec := env.doJSONBearer(ep.method, ep.path, ep.body, adminTok)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404", ep.method, ep.path, rec.Code)
		}
		decodeErrorResponse(t, rec)
	}

	// Malformed JSON and empty body -> 400.
	for _, badBody := range []string{"", "{not-json"} {
		if rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", badBody, adminTok); rec.Code != http.StatusBadRequest {
			t.Errorf("POST create body=%q status=%d, want 400", badBody, rec.Code)
		}
		if rec := env.doJSONBearer(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r1.ID), badBody, adminTok); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT update body=%q status=%d, want 400", badBody, rec.Code)
		}
		if rec := env.doJSONBearer(http.MethodPost, fmt.Sprintf("/api/v1/resources/%d/book", r1.ID), badBody, userTok); rec.Code != http.StatusBadRequest {
			t.Errorf("POST book body=%q status=%d, want 400", badBody, rec.Code)
		}
	}

	// Empty / whitespace name -> 400 on POST & PUT.
	for _, payload := range []string{`{"name":""}`, `{"name":"   ","description":"ok"}`} {
		if rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", payload, adminTok); rec.Code != http.StatusBadRequest {
			t.Errorf("POST create %s status=%d, want 400", payload, rec.Code)
		}
		if rec := env.doJSONBearer(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r1.ID), payload, adminTok); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT update %s status=%d, want 400", payload, rec.Code)
		}
	}

	// Duplicate name -> 409 on POST & PUT.
	if rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Alpha"}`, adminTok); rec.Code != http.StatusConflict {
		t.Errorf("POST duplicate name status=%d, want 409", rec.Code)
	}
	if rec := env.doJSONBearer(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r2.ID), `{"name":"Alpha"}`, adminTok); rec.Code != http.StatusConflict {
		t.Errorf("PUT duplicate name status=%d, want 409", rec.Code)
	}

	// Invalid booking durations -> 400.
	bookPath := fmt.Sprintf("/api/v1/resources/%d/book", r1.ID)
	for _, badDur := range []string{"", "   ", "0s", "0d", "-1h", "1d-2h", "1d0", "2w", "invalid"} {
		body := fmt.Sprintf(`{"duration":%q}`, badDur)
		rec := env.doJSONBearer(http.MethodPost, bookPath, body, userTok)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST book duration=%q status=%d, want 400", badDur, rec.Code)
		}
		decodeErrorResponse(t, rec)
	}
}

func TestBookingSpoofingProtectionDoubleBookAndAdminBookedRules(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	res := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"GPU Box","description":"A100"}`, adminTok))
	idPath := fmt.Sprintf("/api/v1/resources/%d", res.ID)
	bookPath := idPath + "/book"
	releasePath := idPath + "/release"

	// User attempts to spoof booked_by="admin" in JSON payload; server must bind booked_by="user".
	tBook := env.clock.Now()
	rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"2h","booked_by":"admin"}`, userTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST book status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	booked := decodeResource(t, rec)
	if booked.State != model.StateBooked || booked.Booking == nil {
		t.Fatalf("expected booked resource, got %+v", booked)
	}
	if booked.Booking.BookedBy != apiUserUser {
		t.Fatalf("BookedBy = %q, want authenticated user %q (spoofed payload must be ignored)", booked.Booking.BookedBy, apiUserUser)
	}
	if booked.Booking.Duration != "2h" || !booked.Booking.BookedAt.Equal(tBook) || !booked.Booking.BookedUntil.Equal(tBook.Add(2*time.Hour)) {
		t.Errorf("unexpected booking fields: %+v", booked.Booking)
	}

	// Double-booking returns 409 for both user and admin.
	if rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"30m"}`, userTok); rec.Code != http.StatusConflict {
		t.Errorf("user double-book status = %d, want 409", rec.Code)
	}
	if rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"30m"}`, adminTok); rec.Code != http.StatusConflict {
		t.Errorf("admin double-book status = %d, want 409", rec.Code)
	}

	// Admin PUT while booked succeeds and preserves active booking.
	env.clock.Advance(10 * time.Minute)
	rec = env.doJSONBearer(http.MethodPut, idPath, `{"name":"GPU Box Prime","description":"A100 80GB"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT while booked status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	updated := decodeResource(t, rec)
	if updated.Name != "GPU Box Prime" || updated.Description != "A100 80GB" {
		t.Errorf("updated metadata = (%q, %q), want GPU Box Prime / A100 80GB", updated.Name, updated.Description)
	}
	if updated.State != model.StateBooked || updated.Booking == nil || updated.Booking.BookedBy != apiUserUser {
		t.Errorf("PUT while booked altered booking state: %+v", updated)
	}

	// Admin DELETE while booked returns 409 Conflict.
	rec = env.doJSONBearer(http.MethodDelete, idPath, "", adminTok)
	if rec.Code != http.StatusConflict {
		t.Fatalf("admin DELETE while booked status = %d, want 409", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// User releases own booking (empty body) -> 200, booking omitted in JSON.
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", userTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner POST release status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	var rawReleased map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawReleased); err != nil {
		t.Fatalf("unmarshal released map: %v", err)
	}
	if _, hasBooking := rawReleased["booking"]; hasBooking {
		t.Errorf("released resource JSON must omit booking, got %s", rec.Body.String())
	}
	released := decodeResource(t, rec)
	if released.State != model.StateAvailable || released.Booking != nil {
		t.Errorf("released = %+v, want available", released)
	}

	// Admin DELETE now succeeds -> 204.
	rec = env.doJSONBearer(http.MethodDelete, idPath, "", adminTok)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE after release status = %d, want 204", rec.Code)
	}
}

func TestReleaseAuthorizationAndConflict(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	res := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Router 1"}`, adminTok))
	bookPath := fmt.Sprintf("/api/v1/resources/%d/book", res.ID)
	releasePath := fmt.Sprintf("/api/v1/resources/%d/release", res.ID)

	// Releasing available resource returns 409 for both user and admin.
	if rec := env.doJSONBearer(http.MethodPost, releasePath, "", userTok); rec.Code != http.StatusConflict {
		t.Errorf("user release available status = %d, want 409", rec.Code)
	}
	if rec := env.doJSONBearer(http.MethodPost, releasePath, "", adminTok); rec.Code != http.StatusConflict {
		t.Errorf("admin release available status = %d, want 409", rec.Code)
	}

	// Admin books resource; non-admin user gets 403 trying to release admin's booking.
	if rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"1h"}`, adminTok); rec.Code != http.StatusOK {
		t.Fatalf("admin book status = %d, want 200", rec.Code)
	}
	rec := env.doJSONBearer(http.MethodPost, releasePath, "", userTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user release admin booking status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin releases own booking -> 200.
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin release own booking status = %d, want 200", rec.Code)
	}

	// User books resource; admin force-releases user's booking -> 200.
	if rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"2h"}`, userTok); rec.Code != http.StatusOK {
		t.Fatalf("user book status = %d, want 200", rec.Code)
	}
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin force-release status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	released := decodeResource(t, rec)
	if released.State != model.StateAvailable || released.Booking != nil {
		t.Errorf("force-released = %+v, want available", released)
	}
}

func TestClockDrivenAutoExpiryOverHTTP(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	res := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"Expiry Runner"}`, adminTok))
	idPath := fmt.Sprintf("/api/v1/resources/%d", res.ID)
	bookPath := idPath + "/book"
	releasePath := idPath + "/release"

	// Book for 1d12h (36h) as user.
	tStart := env.clock.Now()
	if rec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"1d12h"}`, userTok); rec.Code != http.StatusOK {
		t.Fatalf("user book 1d12h status = %d, want 200", rec.Code)
	}
	until := tStart.Add(36 * time.Hour)

	// 1ns before expiry: re-authenticate after 36h clock jump; still booked, delete blocked with 409.
	env.clock.Set(until.Add(-1 * time.Nanosecond))
	adminTok = env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok = env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	gotBefore := decodeResource(t, env.doJSONBearer(http.MethodGet, idPath, "", userTok))
	if gotBefore.State != model.StateBooked || gotBefore.Booking == nil {
		t.Fatalf("1ns before expiry got %+v, want booked", gotBefore)
	}
	if rec := env.doJSONBearer(http.MethodDelete, idPath, "", adminTok); rec.Code != http.StatusConflict {
		t.Errorf("DELETE 1ns before expiry status = %d, want 409", rec.Code)
	}

	// At exact booked_until: GET list reflects auto-expiry, release returns 409, and immediate re-book succeeds.
	env.clock.Set(until)
	listRec := env.doJSONBearer(http.MethodGet, "/api/v1/resources", "", userTok)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET list at expiry status = %d, want 200", listRec.Code)
	}
	var list []model.Resource
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(list) != 1 || list[0].State != model.StateAvailable || list[0].Booking != nil {
		t.Fatalf("GET list at expiry = %+v, want single available resource", list)
	}

	if rec := env.doJSONBearer(http.MethodPost, releasePath, "", userTok); rec.Code != http.StatusConflict {
		t.Errorf("release after auto-expiry status = %d, want 409", rec.Code)
	}

	rebookRec := env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"45m"}`, adminTok)
	if rebookRec.Code != http.StatusOK {
		t.Fatalf("re-book after expiry status = %d, want 200 (body=%q)", rebookRec.Code, rebookRec.Body.String())
	}
	rebooked := decodeResource(t, rebookRec)
	if rebooked.State != model.StateBooked || rebooked.Booking == nil || rebooked.Booking.BookedBy != apiAdminUser {
		t.Fatalf("rebooked = %+v, want booked by admin", rebooked)
	}

	// After second lease expires (45m > 15m access TTL), re-authenticate and DELETE succeeds with 204.
	env.clock.Advance(45 * time.Minute)
	adminTok = env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	if rec := env.doJSONBearer(http.MethodDelete, idPath, "", adminTok); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE after second lease expiry status = %d, want 204", rec.Code)
	}
}

func TestAPIDeviceIconCreateAndUpdate(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken

	// 1. POST /api/v1/resources with explicit valid icons, omitted/empty/null default, and case/whitespace normalization.
	createCases := []struct {
		name string
		body string
		want model.DeviceIcon
	}{
		{name: "explicit laptop", body: `{"name":"Dev-Laptop","description":"ThinkPad","icon":"laptop"}`, want: model.IconLaptop},
		{name: "explicit smartphone", body: `{"name":"Dev-Phone","description":"Pixel","icon":"smartphone"}`, want: model.IconSmartphone},
		{name: "explicit chip", body: `{"name":"Dev-Chip","description":"FPGA","icon":"chip"}`, want: model.IconChip},
		{name: "explicit gear", body: `{"name":"Dev-Gear","description":"Generic","icon":"gear"}`, want: model.IconGear},
		{name: "omitted icon defaults to gear", body: `{"name":"Dev-Omitted","description":"No icon field"}`, want: model.IconGear},
		{name: "empty icon defaults to gear", body: `{"name":"Dev-Empty","description":"Empty icon","icon":""}`, want: model.IconGear},
		{name: "whitespace icon defaults to gear", body: `{"name":"Dev-Spaces","description":"Spaces","icon":"   "}`, want: model.IconGear},
		{name: "null icon defaults to gear", body: `{"name":"Dev-Null","description":"Null","icon":null}`, want: model.IconGear},
		{name: "normalized mixed-case padded", body: `{"name":"Dev-Norm","description":"Normalized","icon":"  SmartPhone\t"}`, want: model.IconSmartphone},
	}

	created := make(map[string]model.Resource, len(createCases))
	for _, tc := range createCases {
		t.Run("POST "+tc.name, func(t *testing.T) {
			rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", tc.body, adminTok)
			if rec.Code != http.StatusCreated {
				t.Fatalf("POST status = %d, want 201 (body=%q)", rec.Code, rec.Body.String())
			}
			var raw map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
				t.Fatalf("unmarshal raw JSON: %v", err)
			}
			if raw["icon"] != string(tc.want) {
				t.Errorf("JSON icon = %v, want %q (body=%s)", raw["icon"], tc.want, rec.Body.String())
			}
			res := decodeResource(t, rec)
			if res.Icon != tc.want {
				t.Errorf("decoded Icon = %q, want %q", res.Icon, tc.want)
			}
			// Verify GET by ID returns the persisted icon.
			getRec := env.doJSONBearer(http.MethodGet, fmt.Sprintf("/api/v1/resources/%d", res.ID), "", userTok)
			if getRec.Code != http.StatusOK {
				t.Fatalf("GET status = %d, want 200", getRec.Code)
			}
			if got := decodeResource(t, getRec); got.Icon != tc.want {
				t.Errorf("GET Icon = %q, want %q", got.Icon, tc.want)
			}
			created[tc.name] = res
		})
	}

	// 2. POST /api/v1/resources with invalid icons -> 400 Bad Request.
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "unknown icon", body: `{"name":"Bad-1","icon":"server"}`},
		{name: "svg filename", body: `{"name":"Bad-2","icon":"device-laptop.svg"}`},
		{name: "path traversal", body: `{"name":"Bad-3","icon":"../site.svg"}`},
		{name: "non-string icon", body: `{"name":"Bad-4","icon":123}`},
	} {
		t.Run("POST invalid "+tc.name, func(t *testing.T) {
			rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", tc.body, adminTok)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST invalid icon status = %d, want 400 (body=%q)", rec.Code, rec.Body.String())
			}
			decodeErrorResponse(t, rec)
		})
	}

	// 3. PUT /api/v1/resources/:id changing icon, preserving icon on omission, and rejecting invalid icon.
	target := created["explicit laptop"]
	idPath := fmt.Sprintf("/api/v1/resources/%d", target.ID)

	// Change icon from laptop -> chip (with case/whitespace normalization).
	rec := env.doJSONBearer(http.MethodPut, idPath, `{"name":"Dev-Laptop","description":"Now a chip","icon":"  ChIp  "}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT change icon status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if updated := decodeResource(t, rec); updated.Icon != model.IconChip {
		t.Errorf("PUT change icon = %q, want %q", updated.Icon, model.IconChip)
	}

	// Omitting icon (or empty/whitespace icon) preserves existing icon ("chip").
	for _, body := range []string{
		`{"name":"Dev-Laptop","description":"Omitted icon"}`,
		`{"name":"Dev-Laptop","description":"Empty icon","icon":""}`,
		`{"name":"Dev-Laptop","description":"Whitespace icon","icon":"   "}`,
	} {
		rec = env.doJSONBearer(http.MethodPut, idPath, body, adminTok)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %s status = %d, want 200 (body=%q)", body, rec.Code, rec.Body.String())
		}
		if preserved := decodeResource(t, rec); preserved.Icon != model.IconChip {
			t.Errorf("PUT %s reset Icon to %q, want preserved %q", body, preserved.Icon, model.IconChip)
		}
	}

	// Invalid icon on PUT returns 400 and does NOT mutate existing row.
	for _, badBody := range []string{
		`{"name":"Mutated","description":"Bad","icon":"server"}`,
		`{"name":"Mutated","description":"Bad","icon":"../site.svg"}`,
		`{"name":"Mutated","description":"Bad","icon":42}`,
	} {
		rec = env.doJSONBearer(http.MethodPut, idPath, badBody, adminTok)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT invalid icon (%s) status = %d, want 400 (body=%q)", badBody, rec.Code, rec.Body.String())
		}
		decodeErrorResponse(t, rec)
	}
	afterBad := decodeResource(t, env.doJSONBearer(http.MethodGet, idPath, "", adminTok))
	if afterBad.Name != "Dev-Laptop" || afterBad.Icon != model.IconChip {
		t.Errorf("row mutated after invalid PUT: got %+v, want Name=Dev-Laptop Icon=chip", afterBad)
	}

	// Non-admin cannot POST or PUT icon -> 403 Forbidden.
	if rec := env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"User-Node","icon":"laptop"}`, userTok); rec.Code != http.StatusForbidden {
		t.Errorf("user POST with icon status = %d, want 403", rec.Code)
	}
	if rec := env.doJSONBearer(http.MethodPut, idPath, `{"name":"Dev-Laptop","icon":"gear"}`, userTok); rec.Code != http.StatusForbidden {
		t.Errorf("user PUT with icon status = %d, want 403", rec.Code)
	}

	// Admin can update icon while resource is actively booked without losing booking state.
	if rec := env.doJSONBearer(http.MethodPost, idPath+"/book", `{"duration":"1h"}`, userTok); rec.Code != http.StatusOK {
		t.Fatalf("book status = %d, want 200", rec.Code)
	}
	rec = env.doJSONBearer(http.MethodPut, idPath, `{"name":"Dev-Laptop","description":"Booked & updated","icon":"smartphone"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT icon while booked status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	bookedUpdated := decodeResource(t, rec)
	if bookedUpdated.Icon != model.IconSmartphone || bookedUpdated.State != model.StateBooked || bookedUpdated.Booking == nil || bookedUpdated.Booking.BookedBy != apiUserUser {
		t.Errorf("PUT icon while booked = %+v, want smartphone icon with active user booking", bookedUpdated)
	}
}

func TestAPIMultiUserAuthorization(t *testing.T) {
	env := newTestEnv(t)
	adminTok := env.loginAPI(t, apiAdminUser, apiAdminPass).AccessToken
	admin2Tok := env.loginAPI(t, apiAdmin2User, apiAdmin2Pass).AccessToken
	userTok := env.loginAPI(t, apiUserUser, apiUserPass).AccessToken
	user2Tok := env.loginAPI(t, apiUser2User, apiUser2Pass).AccessToken

	// admin2 can create resources.
	created := decodeResource(t, env.doJSONBearer(http.MethodPost, "/api/v1/resources", `{"name":"MultiUser Box","description":"Initial"}`, admin2Tok))
	idPath := fmt.Sprintf("/api/v1/resources/%d", created.ID)
	bookPath := idPath + "/book"
	releasePath := idPath + "/release"

	// admin2 can update resources.
	rec := env.doJSONBearer(http.MethodPut, idPath, `{"name":"MultiUser Box v2","description":"Updated by admin2"}`, admin2Tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin2 PUT status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	// user books resource -> booked_by == "user".
	rec = env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"2h"}`, userTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("user POST book status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	booked := decodeResource(t, rec)
	if booked.State != model.StateBooked || booked.Booking == nil || booked.Booking.BookedBy != apiUserUser {
		t.Fatalf("booked = %+v, want booked_by=%q", booked, apiUserUser)
	}

	// user2 gets 403 Forbidden trying to release user's booking.
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", user2Tok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user2 release user booking status = %d, want 403 (body=%q)", rec.Code, rec.Body.String())
	}
	decodeErrorResponse(t, rec)

	// user can release own booking -> 200.
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", userTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("user release own booking status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	// admin books resource; admin2 can force-release admin's booking.
	rec = env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"1h"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin POST book status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", admin2Tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin2 force-release admin booking status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if released := decodeResource(t, rec); released.State != model.StateAvailable || released.Booking != nil {
		t.Fatalf("after admin2 force-release got %+v, want available", released)
	}

	// user books again; admin2 can force-release any regular user's booking.
	rec = env.doJSONBearer(http.MethodPost, bookPath, `{"duration":"30m"}`, userTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("user re-book status = %d, want 200", rec.Code)
	}
	rec = env.doJSONBearer(http.MethodPost, releasePath, "", admin2Tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin2 force-release user booking status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	// admin2 can delete resources.
	rec = env.doJSONBearer(http.MethodDelete, idPath, "", admin2Tok)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin2 DELETE status = %d, want 204 (body=%q)", rec.Code, rec.Body.String())
	}
}
