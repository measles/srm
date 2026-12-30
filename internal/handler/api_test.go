package handler

import (
	"bytes"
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

	"resource-manager/internal/config"
	"resource-manager/internal/model"
	"resource-manager/internal/store"
)

const (
	apiAdminUser = "admin"
	apiAdminPass = "admin-secret-pw"
	apiUserUser  = "user"
	apiUserPass  = "user-secret-pw"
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
		Admin: config.Credentials{Username: apiAdminUser, Password: apiAdminPass},
		User:  config.Credentials{Username: apiUserUser, Password: apiUserPass},
	}
	return &testEnv{
		router: NewRouter(st, authCfg),
		store:  st,
		clock:  clk,
	}
}

func (e *testEnv) doJSON(method, path, body, username, password string) *httptest.ResponseRecorder {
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
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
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
	rec := env.doJSON(http.MethodGet, "/health", "", "", "")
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
	recDown := env.doJSON(http.MethodGet, "/health", "", "", "")
	if recDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health (DB closed) status = %d, want %d (body=%q)", recDown.Code, http.StatusServiceUnavailable, recDown.Body.String())
	}
	errResp := decodeErrorResponse(t, recDown)
	if errResp.Error != "database unavailable" {
		t.Errorf("error = %q, want %q", errResp.Error, "database unavailable")
	}
}

func TestAPIRequiresAuthentication(t *testing.T) {
	env := newTestEnv(t)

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

	for _, ep := range endpoints {
		t.Run("no auth "+ep.method+" "+ep.path, func(t *testing.T) {
			rec := env.doJSON(ep.method, ep.path, ep.body, "", "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Error("missing WWW-Authenticate header on 401")
			}
			errResp := decodeErrorResponse(t, rec)
			if errResp.Error != "unauthorized" {
				t.Errorf("error = %q, want %q", errResp.Error, "unauthorized")
			}
		})

		t.Run("wrong creds "+ep.method+" "+ep.path, func(t *testing.T) {
			rec := env.doJSON(ep.method, ep.path, ep.body, apiAdminUser, "wrong-password")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			decodeErrorResponse(t, rec)
		})
	}
}

func TestAdminCRUDLifecycleAndUserRBAC(t *testing.T) {
	env := newTestEnv(t)

	// Empty list returns non-null JSON array [] for both user and admin.
	for _, creds := range [][2]string{{apiAdminUser, apiAdminPass}, {apiUserUser, apiUserPass}} {
		rec := env.doJSON(http.MethodGet, "/api/v1/resources", "", creds[0], creds[1])
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/resources (%s) status = %d, want 200", creds[0], rec.Code)
		}
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("empty list body = %q, want \"[]\"", rec.Body.String())
		}
	}

	// Non-admin cannot POST create -> 403.
	rec := env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Server A"}`, apiUserUser, apiUserPass)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user POST create status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin POST create -> 201, booking field omitted in raw JSON.
	rec = env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"  Staging Server A  ","description":"Lab rack 2"}`, apiAdminUser, apiAdminPass)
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
	for _, creds := range [][2]string{{apiAdminUser, apiAdminPass}, {apiUserUser, apiUserPass}} {
		listRec := env.doJSON(http.MethodGet, "/api/v1/resources", "", creds[0], creds[1])
		if listRec.Code != http.StatusOK {
			t.Fatalf("GET list (%s) status = %d, want 200", creds[0], listRec.Code)
		}
		var list []model.Resource
		if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
			t.Fatalf("unmarshal list: %v", err)
		}
		if len(list) != 1 || list[0].ID != created.ID {
			t.Fatalf("list = %+v, want 1 item with ID %d", list, created.ID)
		}

		getRec := env.doJSON(http.MethodGet, idPath, "", creds[0], creds[1])
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET by id (%s) status = %d, want 200", creds[0], getRec.Code)
		}
		got := decodeResource(t, getRec)
		if got.ID != created.ID || got.Name != created.Name {
			t.Errorf("GET by id = %+v, want %+v", got, created)
		}
	}

	// Non-admin cannot PUT update -> 403.
	rec = env.doJSON(http.MethodPut, idPath, `{"name":"Hacked","description":"nope"}`, apiUserUser, apiUserPass)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user PUT update status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin PUT update -> 200.
	env.clock.Advance(5 * time.Minute)
	rec = env.doJSON(http.MethodPut, idPath, `{"name":"Staging Server A2","description":"Rack 3"}`, apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT update status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	updated := decodeResource(t, rec)
	if updated.Name != "Staging Server A2" || updated.Description != "Rack 3" {
		t.Errorf("updated = %+v, want Staging Server A2 / Rack 3", updated)
	}

	// Non-admin cannot DELETE -> 403.
	rec = env.doJSON(http.MethodDelete, idPath, "", apiUserUser, apiUserPass)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user DELETE status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin DELETE -> 204 No Content with empty body.
	rec = env.doJSON(http.MethodDelete, idPath, "", apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE status = %d, want 204 (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Errorf("204 DELETE body = %q, want empty", rec.Body.String())
	}

	// Deleted resource returns 404.
	rec = env.doJSON(http.MethodGet, idPath, "", apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted resource status = %d, want 404", rec.Code)
	}
	decodeErrorResponse(t, rec)
}

func TestAPIValidationAndStatusMatrix(t *testing.T) {
	env := newTestEnv(t)

	// Seed two resources.
	r1 := decodeResource(t, env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Alpha","description":"one"}`, apiAdminUser, apiAdminPass))
	r2 := decodeResource(t, env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Beta","description":"two"}`, apiAdminUser, apiAdminPass))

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
			rec := env.doJSON(ep.method, ep.path, ep.body, apiAdminUser, apiAdminPass)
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
		rec := env.doJSON(ep.method, ep.path, ep.body, apiAdminUser, apiAdminPass)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404", ep.method, ep.path, rec.Code)
		}
		decodeErrorResponse(t, rec)
	}

	// Malformed JSON and empty body -> 400.
	for _, badBody := range []string{"", "{not-json"} {
		if rec := env.doJSON(http.MethodPost, "/api/v1/resources", badBody, apiAdminUser, apiAdminPass); rec.Code != http.StatusBadRequest {
			t.Errorf("POST create body=%q status=%d, want 400", badBody, rec.Code)
		}
		if rec := env.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r1.ID), badBody, apiAdminUser, apiAdminPass); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT update body=%q status=%d, want 400", badBody, rec.Code)
		}
		if rec := env.doJSON(http.MethodPost, fmt.Sprintf("/api/v1/resources/%d/book", r1.ID), badBody, apiUserUser, apiUserPass); rec.Code != http.StatusBadRequest {
			t.Errorf("POST book body=%q status=%d, want 400", badBody, rec.Code)
		}
	}

	// Empty / whitespace name -> 400 on POST & PUT.
	for _, payload := range []string{`{"name":""}`, `{"name":"   ","description":"ok"}`} {
		if rec := env.doJSON(http.MethodPost, "/api/v1/resources", payload, apiAdminUser, apiAdminPass); rec.Code != http.StatusBadRequest {
			t.Errorf("POST create %s status=%d, want 400", payload, rec.Code)
		}
		if rec := env.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r1.ID), payload, apiAdminUser, apiAdminPass); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT update %s status=%d, want 400", payload, rec.Code)
		}
	}

	// Duplicate name -> 409 on POST & PUT.
	if rec := env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Alpha"}`, apiAdminUser, apiAdminPass); rec.Code != http.StatusConflict {
		t.Errorf("POST duplicate name status=%d, want 409", rec.Code)
	}
	if rec := env.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/resources/%d", r2.ID), `{"name":"Alpha"}`, apiAdminUser, apiAdminPass); rec.Code != http.StatusConflict {
		t.Errorf("PUT duplicate name status=%d, want 409", rec.Code)
	}

	// Invalid booking durations -> 400.
	bookPath := fmt.Sprintf("/api/v1/resources/%d/book", r1.ID)
	for _, badDur := range []string{"", "   ", "0s", "0d", "-1h", "1d-2h", "1d0", "2w", "invalid"} {
		body := fmt.Sprintf(`{"duration":%q}`, badDur)
		rec := env.doJSON(http.MethodPost, bookPath, body, apiUserUser, apiUserPass)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST book duration=%q status=%d, want 400", badDur, rec.Code)
		}
		decodeErrorResponse(t, rec)
	}
}

func TestBookingSpoofingProtectionDoubleBookAndAdminBookedRules(t *testing.T) {
	env := newTestEnv(t)

	res := decodeResource(t, env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"GPU Box","description":"A100"}`, apiAdminUser, apiAdminPass))
	idPath := fmt.Sprintf("/api/v1/resources/%d", res.ID)
	bookPath := idPath + "/book"
	releasePath := idPath + "/release"

	// User attempts to spoof booked_by="admin" in JSON payload; server must bind booked_by="user".
	tBook := env.clock.Now()
	rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"2h","booked_by":"admin"}`, apiUserUser, apiUserPass)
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
	if rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"30m"}`, apiUserUser, apiUserPass); rec.Code != http.StatusConflict {
		t.Errorf("user double-book status = %d, want 409", rec.Code)
	}
	if rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"30m"}`, apiAdminUser, apiAdminPass); rec.Code != http.StatusConflict {
		t.Errorf("admin double-book status = %d, want 409", rec.Code)
	}

	// Admin PUT while booked succeeds and preserves active booking.
	env.clock.Advance(15 * time.Minute)
	rec = env.doJSON(http.MethodPut, idPath, `{"name":"GPU Box Prime","description":"A100 80GB"}`, apiAdminUser, apiAdminPass)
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
	rec = env.doJSON(http.MethodDelete, idPath, "", apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusConflict {
		t.Fatalf("admin DELETE while booked status = %d, want 409", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// User releases own booking (empty body) -> 200, booking omitted in JSON.
	rec = env.doJSON(http.MethodPost, releasePath, "", apiUserUser, apiUserPass)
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
	rec = env.doJSON(http.MethodDelete, idPath, "", apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE after release status = %d, want 204", rec.Code)
	}
}

func TestReleaseAuthorizationAndConflict(t *testing.T) {
	env := newTestEnv(t)

	res := decodeResource(t, env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Router 1"}`, apiAdminUser, apiAdminPass))
	bookPath := fmt.Sprintf("/api/v1/resources/%d/book", res.ID)
	releasePath := fmt.Sprintf("/api/v1/resources/%d/release", res.ID)

	// Releasing available resource returns 409 for both user and admin.
	if rec := env.doJSON(http.MethodPost, releasePath, "", apiUserUser, apiUserPass); rec.Code != http.StatusConflict {
		t.Errorf("user release available status = %d, want 409", rec.Code)
	}
	if rec := env.doJSON(http.MethodPost, releasePath, "", apiAdminUser, apiAdminPass); rec.Code != http.StatusConflict {
		t.Errorf("admin release available status = %d, want 409", rec.Code)
	}

	// Admin books resource; non-admin user gets 403 trying to release admin's booking.
	if rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"1h"}`, apiAdminUser, apiAdminPass); rec.Code != http.StatusOK {
		t.Fatalf("admin book status = %d, want 200", rec.Code)
	}
	rec := env.doJSON(http.MethodPost, releasePath, "", apiUserUser, apiUserPass)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user release admin booking status = %d, want 403", rec.Code)
	}
	decodeErrorResponse(t, rec)

	// Admin releases own booking -> 200.
	rec = env.doJSON(http.MethodPost, releasePath, "", apiAdminUser, apiAdminPass)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin release own booking status = %d, want 200", rec.Code)
	}

	// User books resource; admin force-releases user's booking -> 200.
	if rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"2h"}`, apiUserUser, apiUserPass); rec.Code != http.StatusOK {
		t.Fatalf("user book status = %d, want 200", rec.Code)
	}
	rec = env.doJSON(http.MethodPost, releasePath, "", apiAdminUser, apiAdminPass)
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

	res := decodeResource(t, env.doJSON(http.MethodPost, "/api/v1/resources", `{"name":"Expiry Runner"}`, apiAdminUser, apiAdminPass))
	idPath := fmt.Sprintf("/api/v1/resources/%d", res.ID)
	bookPath := idPath + "/book"
	releasePath := idPath + "/release"

	// Book for 1d12h (36h) as user.
	tStart := env.clock.Now()
	if rec := env.doJSON(http.MethodPost, bookPath, `{"duration":"1d12h"}`, apiUserUser, apiUserPass); rec.Code != http.StatusOK {
		t.Fatalf("user book 1d12h status = %d, want 200", rec.Code)
	}
	until := tStart.Add(36 * time.Hour)

	// 1ns before expiry: still booked, delete blocked with 409.
	env.clock.Set(until.Add(-1 * time.Nanosecond))
	gotBefore := decodeResource(t, env.doJSON(http.MethodGet, idPath, "", apiUserUser, apiUserPass))
	if gotBefore.State != model.StateBooked || gotBefore.Booking == nil {
		t.Fatalf("1ns before expiry got %+v, want booked", gotBefore)
	}
	if rec := env.doJSON(http.MethodDelete, idPath, "", apiAdminUser, apiAdminPass); rec.Code != http.StatusConflict {
		t.Errorf("DELETE 1ns before expiry status = %d, want 409", rec.Code)
	}

	// At exact booked_until: GET list reflects auto-expiry, release returns 409, and immediate re-book succeeds.
	env.clock.Set(until)
	listRec := env.doJSON(http.MethodGet, "/api/v1/resources", "", apiUserUser, apiUserPass)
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

	if rec := env.doJSON(http.MethodPost, releasePath, "", apiUserUser, apiUserPass); rec.Code != http.StatusConflict {
		t.Errorf("release after auto-expiry status = %d, want 409", rec.Code)
	}

	rebookRec := env.doJSON(http.MethodPost, bookPath, `{"duration":"45m"}`, apiAdminUser, apiAdminPass)
	if rebookRec.Code != http.StatusOK {
		t.Fatalf("re-book after expiry status = %d, want 200 (body=%q)", rebookRec.Code, rebookRec.Body.String())
	}
	rebooked := decodeResource(t, rebookRec)
	if rebooked.State != model.StateBooked || rebooked.Booking == nil || rebooked.Booking.BookedBy != apiAdminUser {
		t.Fatalf("rebooked = %+v, want booked by admin", rebooked)
	}

	// After second lease expires, admin DELETE succeeds with 204.
	env.clock.Advance(45 * time.Minute)
	if rec := env.doJSON(http.MethodDelete, idPath, "", apiAdminUser, apiAdminPass); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE after second lease expiry status = %d, want 204", rec.Code)
	}
}
