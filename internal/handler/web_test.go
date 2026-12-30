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
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"resource-manager/internal/auth"
	"resource-manager/internal/model"
)

func (e *testEnv) doWeb(method, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	var body string
	if form != nil {
		body = form.Encode()
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) loginWeb(t *testing.T, username, password string) []*http.Cookie {
	t.Helper()
	rec := e.doWeb(http.MethodPost, "/login", url.Values{
		"username": {username},
		"password": {password},
	}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login (%s) status = %d, want 303 (body=%q)", username, rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Fatalf("POST /login (%s) Location = %q, want \"/\"", username, loc)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) < 2 {
		t.Fatalf("POST /login (%s) set %d cookies, want 2", username, len(cookies))
	}
	return cookies
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertRedirectWithParam(t *testing.T, rec *httptest.ResponseRecorder, wantParam string) string {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d (body=%q)", rec.Code, http.StatusSeeOther, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("invalid redirect Location %q: %v", loc, err)
	}
	if u.Path != "/" {
		t.Errorf("redirect path = %q, want \"/\"", u.Path)
	}
	val := u.Query().Get(wantParam)
	if val == "" {
		t.Errorf("redirect Location %q missing non-empty query param %q", loc, wantParam)
	}
	return loc
}

func TestWebRequiresAuthentication(t *testing.T) {
	env := newTestEnv(t)

	// Unauthenticated GET / redirects 303 /login and clears both cookies.
	t.Run("missing cookies GET / redirects to /login", func(t *testing.T) {
		rec := env.doWeb(http.MethodGet, "/", nil, nil)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("status = %d, want 303", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/login" {
			t.Errorf("Location = %q, want /login", loc)
		}
		cookies := rec.Result().Cookies()
		if ac := findCookie(cookies, auth.AccessCookieName); ac == nil || ac.MaxAge != -1 {
			t.Errorf("expected cleared access cookie, got %+v", ac)
		}
		if rc := findCookie(cookies, auth.RefreshCookieName); rc == nil || rc.MaxAge != -1 {
			t.Errorf("expected cleared refresh cookie, got %+v", rc)
		}
	})

	// Obsolete HTTP Basic Auth on GET / is ignored and redirected to /login.
	t.Run("Basic auth header on GET / redirects to /login", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(apiAdminUser+":"+apiAdminPass)))
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Fatalf("status=%d location=%q, want 303 /login", rec.Code, rec.Header().Get("Location"))
		}
	})

	// Unauthenticated POST /ui/* returns 401 Unauthorized (text/plain).
	postRoutes := []string{
		"/ui/logout",
		"/ui/resources",
		"/ui/resources/1/edit",
		"/ui/resources/1/delete",
		"/ui/resources/1/book",
		"/ui/resources/1/release",
	}
	badCookies := []*http.Cookie{
		{Name: auth.AccessCookieName, Value: "invalid.access.token"},
		{Name: auth.RefreshCookieName, Value: "invalid.refresh.token"},
	}

	for _, path := range postRoutes {
		t.Run("missing cookies POST "+path, func(t *testing.T) {
			rec := env.doWeb(http.MethodPost, path, nil, nil)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Errorf("Content-Type = %q, want text/plain", ct)
			}
		})

		t.Run("invalid cookies POST "+path, func(t *testing.T) {
			rec := env.doWeb(http.MethodPost, path, nil, badCookies)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
	}
}

func TestWebLoginLogoutAndSlidingRenewal(t *testing.T) {
	env := newTestEnv(t)

	// 1. GET /login renders embedded HTML login form with Cache-Control: no-store and no external CDNs.
	loginPageRec := env.doWeb(http.MethodGet, "/login", nil, nil)
	if loginPageRec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", loginPageRec.Code)
	}
	if got := loginPageRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET /login Cache-Control = %q, want no-store", got)
	}
	if ct := loginPageRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /login Content-Type = %q, want text/html", ct)
	}
	loginHTML := loginPageRec.Body.String()
	if !strings.Contains(loginHTML, "<style>") || !strings.Contains(loginHTML, `action="/login"`) {
		t.Errorf("GET /login missing embedded style or form action")
	}
	assertNoExternalAssets(t, loginHTML)
	assertCopyrightFooter(t, loginHTML)

	// 2. GET /login escapes XSS payloads in ?msg= and ?err=.
	xssPath := "/login?msg=" + url.QueryEscape(`<script>alert("m")</script>`) + "&err=" + url.QueryEscape(`<img src=x onerror=alert("e")>`)
	xssRec := env.doWeb(http.MethodGet, xssPath, nil, nil)
	if xssRec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", xssPath, xssRec.Code)
	}
	if strings.Contains(xssRec.Body.String(), "<script>") || strings.Contains(xssRec.Body.String(), "<img src=x") {
		t.Fatalf("XSS payload not escaped on /login")
	}
	if !strings.Contains(xssRec.Body.String(), "&lt;script&gt;alert(&#34;m&#34;)&lt;/script&gt;") ||
		!strings.Contains(xssRec.Body.String(), "&lt;img src=x onerror=alert(&#34;e&#34;)&gt;") {
		t.Errorf("expected HTML-escaped flash banners on /login")
	}

	// 3. POST /login with invalid credentials redirects 303 /login?err=... without setting cookies or leaking password.
	badPass := "SUPER-WRONG-PASS-999"
	badLoginRec := env.doWeb(http.MethodPost, "/login", url.Values{
		"username": {apiUserUser},
		"password": {badPass},
	}, nil)
	if badLoginRec.Code != http.StatusSeeOther {
		t.Fatalf("invalid POST /login status = %d, want 303", badLoginRec.Code)
	}
	if got := badLoginRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("invalid POST /login Cache-Control = %q, want no-store", got)
	}
	badLoc := badLoginRec.Header().Get("Location")
	if !strings.HasPrefix(badLoc, "/login?err=") {
		t.Errorf("invalid POST /login Location = %q, want /login?err=...", badLoc)
	}
	if strings.Contains(badLoc, badPass) {
		t.Errorf("invalid POST /login redirect leaked password: %q", badLoc)
	}
	if len(badLoginRec.Result().Cookies()) != 0 {
		t.Errorf("invalid POST /login must not set auth cookies")
	}

	// 4. POST /login with valid credentials sets both HttpOnly SameSite=Lax JWT cookies and redirects 303 /.
	goodLoginRec := env.doWeb(http.MethodPost, "/login", url.Values{
		"username": {apiUserUser},
		"password": {apiUserPass},
	}, nil)
	if goodLoginRec.Code != http.StatusSeeOther || goodLoginRec.Header().Get("Location") != "/" {
		t.Fatalf("valid POST /login status=%d loc=%q, want 303 /", goodLoginRec.Code, goodLoginRec.Header().Get("Location"))
	}
	if got := goodLoginRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("valid POST /login Cache-Control = %q, want no-store", got)
	}
	initialCookies := goodLoginRec.Result().Cookies()
	ac := findCookie(initialCookies, auth.AccessCookieName)
	rc := findCookie(initialCookies, auth.RefreshCookieName)
	if ac == nil || !ac.HttpOnly || ac.SameSite != http.SameSiteLaxMode || ac.Path != "/" || ac.MaxAge != 900 {
		t.Fatalf("unexpected access cookie after login: %+v", ac)
	}
	if rc == nil || !rc.HttpOnly || rc.SameSite != http.SameSiteLaxMode || rc.Path != "/" || rc.MaxAge != 7200 {
		t.Fatalf("unexpected refresh cookie after login: %+v", rc)
	}

	// 5. GET /login while already authenticated redirects 303 /.
	alreadyLoggedRec := env.doWeb(http.MethodGet, "/login", nil, initialCookies)
	if alreadyLoggedRec.Code != http.StatusSeeOther || alreadyLoggedRec.Header().Get("Location") != "/" {
		t.Fatalf("authenticated GET /login status=%d loc=%q, want 303 /", alreadyLoggedRec.Code, alreadyLoggedRec.Header().Get("Location"))
	}

	// 6. Transparent sliding renewal: advance +16m (access cookie expired, refresh cookie valid).
	env.clock.Advance(16 * time.Minute)
	renewRec := env.doWeb(http.MethodGet, "/", nil, initialCookies)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("GET / after +16m (sliding renewal) status = %d, want 200", renewRec.Code)
	}
	renewedCookies := renewRec.Result().Cookies()
	newAC := findCookie(renewedCookies, auth.AccessCookieName)
	newRC := findCookie(renewedCookies, auth.RefreshCookieName)
	if newAC == nil || newRC == nil {
		t.Fatalf("expected renewed access & refresh Set-Cookie headers, got %+v", renewedCookies)
	}
	if newAC.Value == ac.Value || newRC.Value == rc.Value {
		t.Errorf("expected fresh access and sliding refresh cookie values on renewal")
	}

	// Advance +1h50m (t0 + 2h06m): initial cookies are expired (>2h), renewed cookies still work (sliding +2h from +16m)!
	env.clock.Advance(1*time.Hour + 50*time.Minute)
	expiredRec := env.doWeb(http.MethodGet, "/", nil, initialCookies)
	if expiredRec.Code != http.StatusSeeOther || expiredRec.Header().Get("Location") != "/login" {
		t.Fatalf("expired initial refresh cookie status=%d loc=%q, want 303 /login", expiredRec.Code, expiredRec.Header().Get("Location"))
	}
	if cleared := findCookie(expiredRec.Result().Cookies(), auth.RefreshCookieName); cleared == nil || cleared.MaxAge != -1 {
		t.Errorf("expected expired refresh cookie to be cleared with MaxAge=-1, got %+v", cleared)
	}

	stillValidRec := env.doWeb(http.MethodGet, "/", nil, renewedCookies)
	if stillValidRec.Code != http.StatusOK {
		t.Fatalf("sliding renewed cookies at t0+2h06m status = %d, want 200", stillValidRec.Code)
	}
	latestCookies := stillValidRec.Result().Cookies()
	if len(latestCookies) == 0 {
		latestCookies = renewedCookies
	}

	// 7. POST /ui/logout clears both cookies and redirects 303 /login?msg=Signed+out.
	logoutRec := env.doWeb(http.MethodPost, "/ui/logout", nil, latestCookies)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /ui/logout status = %d, want 303", logoutRec.Code)
	}
	if got := logoutRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("POST /ui/logout Cache-Control = %q, want no-store", got)
	}
	if loc := logoutRec.Header().Get("Location"); loc != "/login?msg=Signed+out" {
		t.Errorf("POST /ui/logout Location = %q, want /login?msg=Signed+out", loc)
	}
	logoutCookies := logoutRec.Result().Cookies()
	if c := findCookie(logoutCookies, auth.AccessCookieName); c == nil || c.MaxAge != -1 || c.Value != "" {
		t.Errorf("logout did not clear access cookie: %+v", c)
	}
	if c := findCookie(logoutCookies, auth.RefreshCookieName); c == nil || c.MaxAge != -1 || c.Value != "" {
		t.Errorf("logout did not clear refresh cookie: %+v", c)
	}
}

func TestWebDashboardRenderingAndRoleVisibility(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Seed resources: one available, one booked by user, one booked by admin.
	rAvail, err := env.store.Create(ctx, "Lab Box Free", "Ready for use", model.IconLaptop)
	if err != nil {
		t.Fatalf("Create(avail) error: %v", err)
	}
	rUserBooked, err := env.store.Create(ctx, "GPU Node User", "Lab GPU rig", model.IconChip)
	if err != nil {
		t.Fatalf("Create(userBooked) error: %v", err)
	}
	rAdminBooked, err := env.store.Create(ctx, "Switch Admin", "Core lab switch", model.IconGear)
	if err != nil {
		t.Fatalf("Create(adminBooked) error: %v", err)
	}

	tStart := env.clock.Now()
	if _, err := env.store.Book(ctx, rUserBooked.ID, apiUserUser, "2h", 2*time.Hour); err != nil {
		t.Fatalf("Book(user) error: %v", err)
	}
	if _, err := env.store.Book(ctx, rAdminBooked.ID, apiAdminUser, "1h", time.Hour); err != nil {
		t.Fatalf("Book(admin) error: %v", err)
	}

	// Advance clock by 15 minutes so remaining time is deterministic: 1h45m0s and 45m0s.
	env.clock.Advance(15 * time.Minute)
	wantUserUntil := tStart.Add(2 * time.Hour).UTC().Format(time.RFC3339)

	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	// Admin view: sees embedded CSS, zero external CDNs, admin badge, Log off button (no JSON API link),
	// Add/Edit/Delete, Force Release on user's booking.
	adminRec := env.doWeb(http.MethodGet, "/", nil, adminCookies)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin GET / status = %d, want 200", adminRec.Code)
	}
	if got := adminRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET / Cache-Control = %q, want no-store", got)
	}
	if ct := adminRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	adminHTML := adminRec.Body.String()

	if !strings.Contains(adminHTML, "<style>") {
		t.Error("expected embedded <style> block in rendered HTML")
	}
	assertNoExternalAssets(t, adminHTML)
	assertCopyrightFooter(t, adminHTML)
	if strings.Contains(adminHTML, "JSON API") || strings.Contains(adminHTML, `href="/api/v1/resources"`) {
		t.Error("dashboard must not contain obsolete JSON API link")
	}
	for _, want := range []string{
		"Signed in as <strong>admin</strong>",
		"badge-admin",
		`action="/ui/logout"`,
		">Log off</button>",
		"Add Resource",
		`action="/ui/resources"`,
		fmt.Sprintf(`action="/ui/resources/%d/edit"`, rAvail.ID),
		fmt.Sprintf(`action="/ui/resources/%d/delete"`, rAvail.ID),
		"Lab Box Free",
		"GPU Node User",
		"Switch Admin",
		wantUserUntil,
		"1h45m0s left",
		"45m0s left",
		">Force Release</button>",
		">Release</button>",
	} {
		if !strings.Contains(adminHTML, want) {
			t.Errorf("admin HTML missing expected snippet %q", want)
		}
	}

	// User view: sees user badge, Log off button, Book on available, Release on own booking, NO Force Release, NO admin forms.
	userRec := env.doWeb(http.MethodGet, "/", nil, userCookies)
	if userRec.Code != http.StatusOK {
		t.Fatalf("user GET / status = %d, want 200", userRec.Code)
	}
	userHTML := userRec.Body.String()
	assertNoExternalAssets(t, userHTML)
	assertCopyrightFooter(t, userHTML)

	for _, want := range []string{
		"Signed in as <strong>user</strong>",
		"badge-user",
		`action="/ui/logout"`,
		">Log off</button>",
		fmt.Sprintf(`action="/ui/resources/%d/book"`, rAvail.ID),
		fmt.Sprintf(`action="/ui/resources/%d/release"`, rUserBooked.ID),
		wantUserUntil,
		"1h45m0s left",
	} {
		if !strings.Contains(userHTML, want) {
			t.Errorf("user HTML missing expected snippet %q", want)
		}
	}

	for _, forbidden := range []string{
		"JSON API",
		"Add Resource",
		`action="/ui/resources"`,
		"/edit\"",
		"/delete\"",
		"Force Release",
		fmt.Sprintf(`action="/ui/resources/%d/release"`, rAdminBooked.ID),
	} {
		if strings.Contains(userHTML, forbidden) {
			t.Errorf("user HTML unexpectedly contains admin/forbidden control %q", forbidden)
		}
	}

	// Advance clock past both leases -> re-authenticate and GET / shows all resources available with Book forms.
	env.clock.Advance(2 * time.Hour)
	userCookies = env.loginWeb(t, apiUserUser, apiUserPass)
	expiredHTML := env.doWeb(http.MethodGet, "/", nil, userCookies).Body.String()
	if strings.Contains(expiredHTML, `<span class="badge badge-booked">booked</span>`) || strings.Contains(expiredHTML, "Booked by <strong>") {
		t.Error("expected expired bookings to render as available after clock advance")
	}
	if !strings.Contains(expiredHTML, fmt.Sprintf(`action="/ui/resources/%d/book"`, rUserBooked.ID)) {
		t.Error("expected expired resource to show Book form")
	}
}

func TestWebXSSEscaping(t *testing.T) {
	env := newTestEnv(t)

	xssName := `<script>alert("name")</script>`
	xssDesc := `<img src=x onerror=alert("desc")>`
	if _, err := env.store.Create(context.Background(), xssName, xssDesc, ""); err != nil {
		t.Fatalf("Create(xss) error: %v", err)
	}

	xssMsg := `<script>alert("msg")</script>`
	xssErr := `<script>alert("err")</script>`
	path := "/?msg=" + url.QueryEscape(xssMsg) + "&err=" + url.QueryEscape(xssErr)

	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	// Test as admin (which also renders value="{{.Resource.Name}}" and value="{{.Resource.Description}}" in Edit forms).
	for role, cookies := range map[string][]*http.Cookie{"admin": adminCookies, "user": userCookies} {
		rec := env.doWeb(http.MethodGet, path, nil, cookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (%s) status = %d, want 200", path, role, rec.Code)
		}
		body := rec.Body.String()

		if strings.Contains(body, "<script>") || strings.Contains(body, "<img src=x") {
			t.Fatalf("XSS payload was not escaped for %s in HTML response", role)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;name&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped resource name for %s", role)
		}
		if !strings.Contains(body, "&lt;img src=x onerror=alert(&#34;desc&#34;)&gt;") {
			t.Errorf("expected HTML-escaped resource description for %s", role)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;msg&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped flash msg for %s", role)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;err&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped flash err for %s", role)
		}
	}
}

func TestWebPRGAdminCRUDAndUserGuards(t *testing.T) {
	env := newTestEnv(t)
	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	// Admin creates resource -> 303 /?msg=...
	createRec := env.doWeb(http.MethodPost, "/ui/resources", url.Values{
		"name":        {"Staging Runner 1"},
		"description": {"Lab rack 1"},
	}, adminCookies)
	loc := assertRedirectWithParam(t, createRec, "msg")

	// Follow PRG redirect -> flash banner and new resource visible.
	page := env.doWeb(http.MethodGet, loc, nil, adminCookies)
	if page.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", loc, page.Code)
	}
	if !strings.Contains(page.Body.String(), "flash-ok") || !strings.Contains(page.Body.String(), "Staging Runner 1") {
		t.Errorf("followed page missing flash-ok or created resource")
	}

	// Empty name & duplicate name -> 303 /?err=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{"name": {"   "}}, adminCookies), "err")
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{"name": {"Staging Runner 1"}}, adminCookies), "err")

	list, err := env.store.List(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 resource in store, got %d (err=%v)", len(list), err)
	}
	id := list[0].ID

	// Non-admin POST to admin UI routes -> 403 Forbidden (store stays unchanged).
	for _, ep := range []struct {
		path string
		form url.Values
	}{
		{"/ui/resources", url.Values{"name": {"Sneaky"}}},
		{fmt.Sprintf("/ui/resources/%d/edit", id), url.Values{"name": {"Hacked"}}},
		{fmt.Sprintf("/ui/resources/%d/delete", id), nil},
	} {
		rec := env.doWeb(http.MethodPost, ep.path, ep.form, userCookies)
		if rec.Code != http.StatusForbidden {
			t.Errorf("user POST %s status = %d, want 403", ep.path, rec.Code)
		}
	}

	// Admin edits resource -> 303 /?msg=...
	editLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", id), url.Values{
		"name":        {"Staging Runner 1B"},
		"description": {"Lab rack 2"},
	}, adminCookies), "msg")
	editPage := env.doWeb(http.MethodGet, editLoc, nil, adminCookies)
	if !strings.Contains(editPage.Body.String(), "Staging Runner 1B") || !strings.Contains(editPage.Body.String(), "Lab rack 2") {
		t.Error("updated resource metadata not visible after PRG edit")
	}

	// Invalid edit inputs -> 303 /?err=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", id), url.Values{"name": {""}}, adminCookies), "err")
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources/abc/edit", url.Values{"name": {"Ok"}}, adminCookies), "err")

	// Admin deletes available resource -> 303 /?msg=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, fmt.Sprintf("/ui/resources/%d/delete", id), nil, adminCookies), "msg")
	remaining, err := env.store.List(context.Background())
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 resources after delete, got %d (err=%v)", len(remaining), err)
	}
}

func TestWebPRGBookingReleaseAndBookedDeleteGuard(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	res, err := env.store.Create(ctx, "Lab Switch 1", "Core", model.IconGear)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	bookPath := fmt.Sprintf("/ui/resources/%d/book", res.ID)
	releasePath := fmt.Sprintf("/ui/resources/%d/release", res.ID)
	editPath := fmt.Sprintf("/ui/resources/%d/edit", res.ID)
	deletePath := fmt.Sprintf("/ui/resources/%d/delete", res.ID)

	// Invalid duration -> 303 /?err=...
	for _, badDur := range []string{"", "0s", "-1h", "1d0", "notaduration"} {
		assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {badDur}}, userCookies), "err")
	}

	// User books with spoofed booked_by form field -> 303 /?msg=..., booked_by MUST be "user".
	bookLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{
		"duration":  {"2h"},
		"booked_by": {"admin"},
	}, userCookies), "msg")
	got, err := env.store.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if got.State != model.StateBooked || got.Booking == nil || got.Booking.BookedBy != apiUserUser {
		t.Fatalf("after UI book got %+v, want booked by %q", got, apiUserUser)
	}
	bookPage := env.doWeb(http.MethodGet, bookLoc, nil, userCookies).Body.String()
	if !strings.Contains(bookPage, "Booked by <strong>user</strong>") || !strings.Contains(bookPage, "2h0m0s left") {
		t.Errorf("booked UI page missing expected lease details")
	}

	// Double-booking via UI -> 303 /?err=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {"30m"}}, adminCookies), "err")

	// Admin can edit metadata while booked -> 303 /?msg=..., active booking preserved.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, editPath, url.Values{
		"name":        {"Lab Switch 1 (Booked)"},
		"description": {"Still active"},
	}, adminCookies), "msg")
	afterEdit, err := env.store.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() after edit error: %v", err)
	}
	if afterEdit.Name != "Lab Switch 1 (Booked)" || afterEdit.State != model.StateBooked || afterEdit.Booking == nil || afterEdit.Booking.BookedBy != apiUserUser {
		t.Fatalf("edit while booked corrupted state: %+v", afterEdit)
	}

	// Admin delete while booked -> 303 /?err=... and resource remains intact.
	errLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, deletePath, nil, adminCookies), "err")
	errPage := env.doWeb(http.MethodGet, errLoc, nil, adminCookies).Body.String()
	if !strings.Contains(errPage, "flash-err") {
		t.Error("expected flash-err banner after blocked delete")
	}
	if _, err := env.store.Get(ctx, res.ID); err != nil {
		t.Fatalf("resource was deleted despite active booking: %v", err)
	}

	// Admin force-releases user's booking -> 303 /?msg=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, adminCookies), "msg")
	afterForce, err := env.store.Get(ctx, res.ID)
	if err != nil || afterForce.State != model.StateAvailable {
		t.Fatalf("after admin force-release got %+v (err=%v), want available", afterForce, err)
	}

	// Admin books resource; non-admin user trying to release gets 403 Forbidden and booking stays intact.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {"1h"}}, adminCookies), "msg")
	forbidRec := env.doWeb(http.MethodPost, releasePath, nil, userCookies)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("user release admin booking status = %d, want 403", forbidRec.Code)
	}
	stillAdminBooked, err := env.store.Get(ctx, res.ID)
	if err != nil || stillAdminBooked.State != model.StateBooked || stillAdminBooked.Booking.BookedBy != apiAdminUser {
		t.Fatalf("admin booking altered after forbidden user release: %+v", stillAdminBooked)
	}

	// Admin releases own booking -> 303 /?msg=...; releasing again while available -> 303 /?err=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, adminCookies), "msg")
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, adminCookies), "err")

	// User books and releases own booking -> 303 /?msg=...
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {"30m"}}, userCookies), "msg")
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, userCookies), "msg")
	finalState, err := env.store.Get(ctx, res.ID)
	if err != nil || finalState.State != model.StateAvailable {
		t.Fatalf("after owner release got %+v (err=%v), want available", finalState, err)
	}
}

func TestWebPRGDeviceIcons(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)

	// 1. Create with explicit icon -> stores normalized icon.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{
		"name":        {"Lab Laptop"},
		"description": {"ThinkPad"},
		"icon":        {"  LAPTOP "},
	}, adminCookies), "msg")

	// 2. Create with omitted icon -> defaults to gear.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{
		"name":        {"Lab Default"},
		"description": {"No icon"},
	}, adminCookies), "msg")

	list, err := env.store.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 resources, got %d (err=%v)", len(list), err)
	}
	if list[0].Icon != model.IconLaptop {
		t.Errorf("list[0].Icon = %q, want %q", list[0].Icon, model.IconLaptop)
	}
	if list[1].Icon != model.IconGear {
		t.Errorf("list[1].Icon = %q, want %q", list[1].Icon, model.IconGear)
	}

	// 3. Create with invalid XSS-shaped icon -> 303 /?err=... and flash is HTML-escaped.
	errLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{
		"name": {"Bad Icon Device"},
		"icon": {"<script>alert(1)</script>"},
	}, adminCookies), "err")
	errPage := env.doWeb(http.MethodGet, errLoc, nil, adminCookies)
	if errPage.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", errLoc, errPage.Code)
	}
	if strings.Contains(errPage.Body.String(), "<script>") {
		t.Fatalf("invalid icon error flash was not HTML-escaped")
	}

	editPath := fmt.Sprintf("/ui/resources/%d/edit", list[0].ID)

	// 4. Edit omitting icon preserves existing laptop icon.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, editPath, url.Values{
		"name":        {"Lab Laptop v2"},
		"description": {"Preserved icon"},
	}, adminCookies), "msg")
	got, err := env.store.Get(ctx, list[0].ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if got.Icon != model.IconLaptop || got.Name != "Lab Laptop v2" {
		t.Errorf("after edit without icon got %+v, want laptop & Lab Laptop v2", got)
	}

	// 5. Edit with explicit icon updates icon.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, editPath, url.Values{
		"name":        {"Lab Laptop v2"},
		"description": {"Now chip"},
		"icon":        {"  ChIp "},
	}, adminCookies), "msg")
	got, err = env.store.Get(ctx, list[0].ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if got.Icon != model.IconChip {
		t.Errorf("after edit with chip icon got %q, want %q", got.Icon, model.IconChip)
	}

	// 6. Edit with invalid icon -> 303 /?err=... and row remains unchanged.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, editPath, url.Values{
		"name":        {"Should Not Save"},
		"description": {"Bad"},
		"icon":        {"invalid-icon"},
	}, adminCookies), "err")
	gotAfterBad, err := env.store.Get(ctx, list[0].ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if gotAfterBad.Name != "Lab Laptop v2" || gotAfterBad.Icon != model.IconChip {
		t.Errorf("row mutated after invalid icon web edit: got %+v", gotAfterBad)
	}
}

func extractHTMLBlock(t *testing.T, html, startMarker, endMarker string) string {
	t.Helper()
	startIdx := strings.Index(html, startMarker)
	if startIdx < 0 {
		t.Fatalf("HTML missing start marker %q", startMarker)
	}
	rest := html[startIdx:]
	endIdx := strings.Index(rest, endMarker)
	if endIdx < 0 {
		t.Fatalf("HTML missing end marker %q after %q", endMarker, startMarker)
	}
	return rest[:endIdx+len(endMarker)]
}

func extractTBodyRows(t *testing.T, html string) []string {
	t.Helper()
	tbody := extractHTMLBlock(t, html, "<tbody>", "</tbody>")
	var rows []string
	search := tbody
	for {
		start := strings.Index(search, "<tr>")
		if start < 0 {
			break
		}
		search = search[start:]
		end := strings.Index(search, "</tr>")
		if end < 0 {
			t.Fatalf("unclosed <tr> inside <tbody>")
		}
		rows = append(rows, search[:end+len("</tr>")])
		search = search[end+len("</tr>"):]
	}
	return rows
}

func assertIconPickerOptions(t *testing.T, formHTML string, wantChecked model.DeviceIcon) {
	t.Helper()
	for _, opt := range model.DeviceIconOptions() {
		preview := fmt.Sprintf(`src="/static/icons/%s"`, opt.File)
		if !strings.Contains(formHTML, preview) {
			t.Errorf("icon picker form missing option preview %q", preview)
		}
		checkedInput := fmt.Sprintf(`<input type="radio" name="icon" value="%s" checked>`, opt.Value)
		uncheckedInput := fmt.Sprintf(`<input type="radio" name="icon" value="%s">`, opt.Value)
		if opt.Value == wantChecked {
			if !strings.Contains(formHTML, checkedInput) {
				t.Errorf("icon picker expected %q to be checked, form:\n%s", opt.Value, formHTML)
			}
		} else {
			if strings.Contains(formHTML, checkedInput) {
				t.Errorf("icon picker unexpectedly checked %q (want %q)", opt.Value, wantChecked)
			}
			if !strings.Contains(formHTML, uncheckedInput) {
				t.Errorf("icon picker missing unchecked option %q", opt.Value)
			}
		}
	}
}

func assertRowStartsWithDeviceIcon(t *testing.T, rowHTML, resourceName string, icon model.DeviceIcon) {
	t.Helper()
	meta := model.DeviceIconMeta(icon)
	firstTDIdx := strings.Index(rowHTML, "<td")
	iconTDIdx := strings.Index(rowHTML, `<td class="col-icon">`)
	nameIdx := strings.Index(rowHTML, "<strong>"+resourceName+"</strong>")

	if iconTDIdx < 0 {
		t.Fatalf("row for %q missing <td class=\"col-icon\">", resourceName)
	}
	if firstTDIdx != iconTDIdx {
		t.Errorf("row for %q: <td class=\"col-icon\"> is not the very first <td> (firstTD=%d, iconTD=%d)", resourceName, firstTDIdx, iconTDIdx)
	}
	if nameIdx < 0 {
		t.Fatalf("row missing resource name <strong>%s</strong>", resourceName)
	}
	if iconTDIdx >= nameIdx {
		t.Errorf("row for %q: <td class=\"col-icon\"> (idx=%d) must appear before resource name (idx=%d)", resourceName, iconTDIdx, nameIdx)
	}

	iconCell := extractHTMLBlock(t, rowHTML, `<td class="col-icon">`, "</td>")
	for _, want := range []string{
		`<img class="device-icon"`,
		fmt.Sprintf(`src="/static/icons/%s"`, meta.File),
		fmt.Sprintf(`alt="%s icon"`, meta.Label),
		fmt.Sprintf(`title="%s"`, meta.Label),
	} {
		if !strings.Contains(iconCell, want) {
			t.Errorf("icon cell for %q missing %q (cell=%q)", resourceName, want, iconCell)
		}
	}
}

func TestWebLoginPageIcons(t *testing.T) {
	env := newTestEnv(t)

	rec := env.doWeb(http.MethodGet, "/login", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", rec.Code)
	}
	html := rec.Body.String()

	assertNoExternalAssets(t, html)
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("GET /login rendered template escaping error ZgotmplZ")
	}

	wantFavicon := `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`
	if !strings.Contains(html, wantFavicon) {
		t.Errorf("GET /login missing favicon link %q", wantFavicon)
	}

	brand := extractHTMLBlock(t, html, `<div class="brand">`, `</div>`)
	imgIdx := strings.Index(brand, `<img class="site-icon" src="/static/icons/site.svg"`)
	h1Idx := strings.Index(brand, `<h1>Resource Manager</h1>`)
	if imgIdx < 0 || h1Idx < 0 {
		t.Fatalf("GET /login .brand block missing site icon or heading:\n%s", brand)
	}
	if imgIdx >= h1Idx {
		t.Errorf("GET /login expected site icon beside/before Resource Manager heading (imgIdx=%d, h1Idx=%d)", imgIdx, h1Idx)
	}

	// Verify both icon URLs referenced by /login are publicly accessible without auth.
	for _, iconURL := range []string{"/favicon.svg", "/static/icons/site.svg"} {
		iconRec := env.doWeb(http.MethodGet, iconURL, nil, nil)
		if iconRec.Code != http.StatusOK {
			t.Errorf("public GET %s status = %d, want 200", iconURL, iconRec.Code)
		}
		if ct := iconRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
			t.Errorf("public GET %s Content-Type = %q, want image/svg+xml", iconURL, ct)
		}
	}
}

func TestWebDashboardIconsAdminAndUserViews(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	seeded := []struct {
		name string
		desc string
		icon model.DeviceIcon
	}{
		{name: "Dev Laptop", desc: "Workstation", icon: model.IconLaptop},
		{name: "Test Phone", desc: "Android handset", icon: model.IconSmartphone},
		{name: "FPGA Board", desc: "SoC board", icon: model.IconChip},
		{name: "Lab Rig", desc: "Generic hardware", icon: model.IconGear},
	}

	ids := make([]int64, 0, len(seeded))
	for _, item := range seeded {
		r, err := env.store.Create(ctx, item.name, item.desc, item.icon)
		if err != nil {
			t.Fatalf("Create(%s) error: %v", item.name, err)
		}
		ids = append(ids, r.ID)
	}

	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	wantFavicon := `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`

	t.Run("admin view", func(t *testing.T) {
		rec := env.doWeb(http.MethodGet, "/", nil, adminCookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin GET / status = %d, want 200", rec.Code)
		}
		html := rec.Body.String()

		assertNoExternalAssets(t, html)
		if strings.Contains(html, "ZgotmplZ") {
			t.Error("admin GET / rendered template escaping error ZgotmplZ")
		}
		if !strings.Contains(html, wantFavicon) {
			t.Errorf("admin GET / missing favicon link %q", wantFavicon)
		}

		// Site icon beside <h1>Resource Manager</h1>.
		header := extractHTMLBlock(t, html, "<header>", "</header>")
		brand := extractHTMLBlock(t, header, `<div class="brand">`, `</div>`)
		siteIconIdx := strings.Index(brand, `<img class="site-icon" src="/static/icons/site.svg"`)
		h1Idx := strings.Index(brand, `<h1>Resource Manager</h1>`)
		if siteIconIdx < 0 || h1Idx < 0 || siteIconIdx >= h1Idx {
			t.Errorf("admin header missing site icon beside <h1>Resource Manager</h1>:\n%s", brand)
		}

		// Role icon next to username: admin.svg present, user.svg absent.
		identity := extractHTMLBlock(t, header, `<span class="user-identity">`, `</span>`)
		roleIconIdx := strings.Index(identity, `<img class="role-icon" src="/static/icons/admin.svg"`)
		usernameIdx := strings.Index(identity, `Signed in as <strong>admin</strong>`)
		if roleIconIdx < 0 || usernameIdx < 0 || roleIconIdx >= usernameIdx {
			t.Errorf("admin header missing admin.svg next to username:\n%s", identity)
		}
		if strings.Contains(identity, "/static/icons/user.svg") || strings.Contains(html, "/static/icons/user.svg") {
			t.Error("admin view must not render /static/icons/user.svg")
		}

		// Add Resource form: all 4 icon options present with gear checked by default.
		addForm := extractHTMLBlock(t, html, `<form class="add-form" method="post" action="/ui/resources">`, `</form>`)
		assertIconPickerOptions(t, addForm, model.IconGear)

		// Table header: icon column appears before Resource column.
		thead := extractHTMLBlock(t, html, "<thead>", "</thead>")
		thIconIdx := strings.Index(thead, `<th class="col-icon"`)
		thResourceIdx := strings.Index(thead, `<th>Resource</th>`)
		if thIconIdx < 0 || thResourceIdx < 0 || thIconIdx >= thResourceIdx {
			t.Errorf("table header expected <th class=\"col-icon\"> before <th>Resource</th>:\n%s", thead)
		}

		// Resource rows: assigned device icon at start of each row + per-row Edit picker pre-checked.
		rows := extractTBodyRows(t, html)
		if len(rows) != len(seeded) {
			t.Fatalf("admin table row count = %d, want %d", len(rows), len(seeded))
		}
		for i, item := range seeded {
			assertRowStartsWithDeviceIcon(t, rows[i], item.name, item.icon)

			editMarker := fmt.Sprintf(`<form class="edit-form" method="post" action="/ui/resources/%d/edit">`, ids[i])
			editForm := extractHTMLBlock(t, rows[i], editMarker, `</form>`)
			assertIconPickerOptions(t, editForm, item.icon)
		}
	})

	t.Run("user view", func(t *testing.T) {
		rec := env.doWeb(http.MethodGet, "/", nil, userCookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("user GET / status = %d, want 200", rec.Code)
		}
		html := rec.Body.String()

		assertNoExternalAssets(t, html)
		if strings.Contains(html, "ZgotmplZ") {
			t.Error("user GET / rendered template escaping error ZgotmplZ")
		}
		if !strings.Contains(html, wantFavicon) {
			t.Errorf("user GET / missing favicon link %q", wantFavicon)
		}

		// Site icon beside <h1>Resource Manager</h1>.
		header := extractHTMLBlock(t, html, "<header>", "</header>")
		brand := extractHTMLBlock(t, header, `<div class="brand">`, `</div>`)
		siteIconIdx := strings.Index(brand, `<img class="site-icon" src="/static/icons/site.svg"`)
		h1Idx := strings.Index(brand, `<h1>Resource Manager</h1>`)
		if siteIconIdx < 0 || h1Idx < 0 || siteIconIdx >= h1Idx {
			t.Errorf("user header missing site icon beside <h1>Resource Manager</h1>:\n%s", brand)
		}

		// Role icon next to username: user.svg present, admin.svg absent.
		identity := extractHTMLBlock(t, header, `<span class="user-identity">`, `</span>`)
		roleIconIdx := strings.Index(identity, `<img class="role-icon" src="/static/icons/user.svg"`)
		usernameIdx := strings.Index(identity, `Signed in as <strong>user</strong>`)
		if roleIconIdx < 0 || usernameIdx < 0 || roleIconIdx >= usernameIdx {
			t.Errorf("user header missing user.svg next to username:\n%s", identity)
		}
		if strings.Contains(identity, "/static/icons/admin.svg") || strings.Contains(html, "/static/icons/admin.svg") {
			t.Error("user view must not render /static/icons/admin.svg")
		}

		// No Add/Edit icon picker forms in user view.
		for _, forbidden := range []string{
			`<fieldset class="icon-picker`,
			`type="radio" name="icon"`,
			`Add Resource`,
			`class="edit-form"`,
		} {
			if strings.Contains(html, forbidden) {
				t.Errorf("user view unexpectedly contains admin picker/form markup %q", forbidden)
			}
		}

		// Resource rows: assigned device icons still rendered at the very start of every row.
		rows := extractTBodyRows(t, html)
		if len(rows) != len(seeded) {
			t.Fatalf("user table row count = %d, want %d", len(rows), len(seeded))
		}
		for i, item := range seeded {
			assertRowStartsWithDeviceIcon(t, rows[i], item.name, item.icon)
		}
	})
}

func TestWebPRGDeviceIconRenderRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)

	// 1. Admin creates resource with icon=laptop via PRG.
	createLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, "/ui/resources", url.Values{
		"name":        {"Roundtrip Laptop"},
		"description": {"Initial laptop icon"},
		"icon":        {"laptop"},
	}, adminCookies), "msg")

	list, err := env.store.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 resource, got %d (err=%v)", len(list), err)
	}
	resID := list[0].ID

	// Follow redirect -> verify /static/icons/device-laptop.svg at row start and laptop pre-checked in edit form.
	afterCreateRec := env.doWeb(http.MethodGet, createLoc, nil, adminCookies)
	if afterCreateRec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", createLoc, afterCreateRec.Code)
	}
	afterCreateHTML := afterCreateRec.Body.String()
	rows := extractTBodyRows(t, afterCreateHTML)
	if len(rows) != 1 {
		t.Fatalf("rows after create = %d, want 1", len(rows))
	}
	assertRowStartsWithDeviceIcon(t, rows[0], "Roundtrip Laptop", model.IconLaptop)
	editMarker := fmt.Sprintf(`<form class="edit-form" method="post" action="/ui/resources/%d/edit">`, resID)
	assertIconPickerOptions(t, extractHTMLBlock(t, rows[0], editMarker, `</form>`), model.IconLaptop)

	// 2. Admin edits resource to icon=chip via PRG.
	editLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", resID), url.Values{
		"name":        {"Roundtrip Chip"},
		"description": {"Switched to chip icon"},
		"icon":        {"chip"},
	}, adminCookies), "msg")

	// Follow redirect -> verify /static/icons/device-chip.svg at row start and chip pre-checked in edit form.
	afterEditRec := env.doWeb(http.MethodGet, editLoc, nil, adminCookies)
	if afterEditRec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", editLoc, afterEditRec.Code)
	}
	afterEditHTML := afterEditRec.Body.String()
	rows = extractTBodyRows(t, afterEditHTML)
	if len(rows) != 1 {
		t.Fatalf("rows after edit = %d, want 1", len(rows))
	}
	assertRowStartsWithDeviceIcon(t, rows[0], "Roundtrip Chip", model.IconChip)
	assertIconPickerOptions(t, extractHTMLBlock(t, rows[0], editMarker, `</form>`), model.IconChip)

	// 3. Admin edits name/description omitting icon -> chip icon remains rendered and pre-checked.
	preserveLoc := assertRedirectWithParam(t, env.doWeb(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", resID), url.Values{
		"name":        {"Roundtrip Chip Preserved"},
		"description": {"Omitted icon field"},
	}, adminCookies), "msg")
	afterPreserveRec := env.doWeb(http.MethodGet, preserveLoc, nil, adminCookies)
	if afterPreserveRec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", preserveLoc, afterPreserveRec.Code)
	}
	rows = extractTBodyRows(t, afterPreserveRec.Body.String())
	if len(rows) != 1 {
		t.Fatalf("rows after preserve edit = %d, want 1", len(rows))
	}
	assertRowStartsWithDeviceIcon(t, rows[0], "Roundtrip Chip Preserved", model.IconChip)
	assertIconPickerOptions(t, extractHTMLBlock(t, rows[0], editMarker, `</form>`), model.IconChip)
}

const expectedFooterRepoURL = "https://github.com/measles/srm"

var (
	reHTTPURL          = regexp.MustCompile(`(?i)http://`)
	reHTTPSURL         = regexp.MustCompile(`(?i)https://[^\s"'<>()]+`)
	reExternalAssetTag = regexp.MustCompile(`(?is)<(link|script|img)\b[^>]*\b(?:href|src)\s*=\s*["']?\s*(?:https?:|//)`)
	reExternalCSSURL   = regexp.MustCompile(`(?i)url\(\s*["']?\s*(?:https?:|//)`)
	reCSSImport        = regexp.MustCompile(`(?i)@import\b`)
)

// checkNoExternalAssets enforces NFR-4: no http:// URLs, no external <link>,
// <script>, <img>, or CSS url(...) / @import assets, and no https:// URL other
// than the single intentional copyright footer hyperlink to the repository.
func checkNoExternalAssets(html string) error {
	if reHTTPURL.MatchString(html) {
		return fmt.Errorf("HTML must not contain http:// URLs (NFR-4)")
	}
	if match := reExternalAssetTag.FindString(html); match != "" {
		return fmt.Errorf("HTML must not reference external <link>, <script>, or <img> assets (NFR-4): %q", match)
	}
	if match := reExternalCSSURL.FindString(html); match != "" {
		return fmt.Errorf("HTML must not reference external CSS url(...) assets (NFR-4): %q", match)
	}
	if reCSSImport.MatchString(html) {
		return fmt.Errorf("HTML must not use CSS @import (NFR-4)")
	}

	httpsMatches := reHTTPSURL.FindAllString(html, -1)
	for _, u := range httpsMatches {
		if u != expectedFooterRepoURL {
			return fmt.Errorf("HTML contains unauthorized https:// URL %q (NFR-4)", u)
		}
	}
	if len(httpsMatches) > 1 {
		return fmt.Errorf("HTML contains %d https:// URLs, want at most 1 intentional footer repo link (NFR-4)", len(httpsMatches))
	}
	if len(httpsMatches) == 1 {
		startIdx := strings.Index(html, `<footer class="site-footer">`)
		if startIdx < 0 {
			return fmt.Errorf("https:// URL %q appears outside <footer class=\"site-footer\"> (NFR-4)", expectedFooterRepoURL)
		}
		rest := html[startIdx:]
		endOffset := strings.Index(rest, `</footer>`)
		if endOffset < 0 {
			return fmt.Errorf("unclosed <footer class=\"site-footer\"> around %q (NFR-4)", expectedFooterRepoURL)
		}
		footerEnd := startIdx + endOffset + len(`</footer>`)
		footerHTML := html[startIdx:footerEnd]
		if !strings.Contains(footerHTML, `href="`+expectedFooterRepoURL+`"`) {
			return fmt.Errorf("https:// URL %q must appear as footer hyperlink href (NFR-4)", expectedFooterRepoURL)
		}
		outsideFooter := html[:startIdx] + html[footerEnd:]
		if reHTTPSURL.MatchString(outsideFooter) {
			return fmt.Errorf("https:// URL appears outside <footer class=\"site-footer\"> (NFR-4)")
		}
	}
	return nil
}

func assertNoExternalAssets(t *testing.T, html string) {
	t.Helper()
	if err := checkNoExternalAssets(html); err != nil {
		t.Error(err)
	}
}

func assertCopyrightFooter(t *testing.T, html string) {
	t.Helper()
	if count := strings.Count(html, `<footer class="site-footer">`); count != 1 {
		t.Fatalf("expected exactly 1 <footer class=\"site-footer\">, got %d", count)
	}
	footer := extractHTMLBlock(t, html, `<footer class="site-footer">`, `</footer>`)
	for _, want := range []string{
		`&copy; 2026`,
		`href="` + expectedFooterRepoURL + `"`,
		`target="_blank"`,
		`rel="noopener noreferrer"`,
		`>Simple Resource Manager</a>`,
	} {
		if !strings.Contains(footer, want) {
			t.Errorf("site footer missing expected snippet %q (footer=%q)", want, footer)
		}
	}
	copyIdx := strings.Index(footer, `&copy; 2026`)
	linkIdx := strings.Index(footer, `<a `)
	textIdx := strings.Index(footer, `>Simple Resource Manager</a>`)
	if copyIdx >= 0 && linkIdx >= 0 && copyIdx >= linkIdx {
		t.Errorf("expected &copy; 2026 before repository link in footer (footer=%q)", footer)
	}
	if linkIdx >= 0 && textIdx >= 0 && linkIdx >= textIdx {
		t.Errorf("expected <a ...> before >Simple Resource Manager</a> in footer (footer=%q)", footer)
	}
}

func TestWebCopyrightFooterAndNoExternalAssets(t *testing.T) {
	env := newTestEnv(t)

	t.Run("login page", func(t *testing.T) {
		for _, path := range []string{"/login", "/login?msg=Signed+out", "/login?err=invalid+credentials"} {
			rec := env.doWeb(http.MethodGet, path, nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
			}
			html := rec.Body.String()
			assertCopyrightFooter(t, html)
			assertNoExternalAssets(t, html)
		}
	})

	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)

	t.Run("dashboard empty state admin and user", func(t *testing.T) {
		for role, cookies := range map[string][]*http.Cookie{"admin": adminCookies, "user": userCookies} {
			rec := env.doWeb(http.MethodGet, "/", nil, cookies)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s GET / (empty) status = %d, want 200", role, rec.Code)
			}
			html := rec.Body.String()
			assertCopyrightFooter(t, html)
			assertNoExternalAssets(t, html)
		}
	})

	if _, err := env.store.Create(context.Background(), "Footer Check Box", "Verify footer with rows", model.IconLaptop); err != nil {
		t.Fatalf("Create() error: %v", err)
	}

	t.Run("dashboard populated state admin and user", func(t *testing.T) {
		for role, cookies := range map[string][]*http.Cookie{"admin": adminCookies, "user": userCookies} {
			rec := env.doWeb(http.MethodGet, "/", nil, cookies)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s GET / (populated) status = %d, want 200", role, rec.Code)
			}
			html := rec.Body.String()
			assertCopyrightFooter(t, html)
			assertNoExternalAssets(t, html)
		}
	})

	t.Run("NFR-4 helper strictly rejects unauthorized external URLs and assets", func(t *testing.T) {
		validHTML := `<!DOCTYPE html><html><head><link rel="icon" href="/favicon.svg"><style>.a{background:url("/static/icons/site.svg")}</style></head><body><img src="/static/icons/site.svg"><footer class="site-footer">&copy; 2026 <a href="https://github.com/measles/srm" target="_blank" rel="noopener noreferrer">Simple Resource Manager</a></footer></body></html>`
		if err := checkNoExternalAssets(validHTML); err != nil {
			t.Fatalf("expected valid self-contained HTML with footer repo link to pass, got: %v", err)
		}

		rejectedCases := []struct {
			name string
			html string
		}{
			{
				name: "plain http link",
				html: `<a href="http://example.com">x</a>`,
			},
			{
				name: "http repo link",
				html: `<footer class="site-footer"><a href="http://github.com/measles/srm">SRM</a></footer>`,
			},
			{
				name: "external https stylesheet link",
				html: `<link rel="stylesheet" href="https://cdn.example.com/app.css">`,
			},
			{
				name: "protocol-relative stylesheet link",
				html: `<link rel="stylesheet" href="//cdn.example.com/app.css">`,
			},
			{
				name: "external https script",
				html: `<script src="https://cdn.example.com/app.js"></script>`,
			},
			{
				name: "protocol-relative script",
				html: `<script src="//cdn.example.com/app.js"></script>`,
			},
			{
				name: "external https img",
				html: `<img src="https://cdn.example.com/logo.png">`,
			},
			{
				name: "protocol-relative img",
				html: `<img src="//cdn.example.com/logo.png">`,
			},
			{
				name: "external CSS url https",
				html: `<style>body{background:url("https://cdn.example.com/bg.png")}</style>`,
			},
			{
				name: "external CSS url protocol-relative",
				html: `<style>body{background:url(//cdn.example.com/bg.png)}</style>`,
			},
			{
				name: "CSS @import",
				html: `<style>@import url("/local.css");</style>`,
			},
			{
				name: "unauthorized https anchor",
				html: `<a href="https://example.com">Other</a>`,
			},
			{
				name: "unauthorized subpath on repo URL",
				html: `<footer class="site-footer"><a href="https://github.com/measles/srm/issues">Issues</a></footer>`,
			},
			{
				name: "repo URL placed outside footer",
				html: `<header><a href="https://github.com/measles/srm">SRM</a></header>`,
			},
			{
				name: "duplicate repo URL",
				html: `<footer class="site-footer"><a href="https://github.com/measles/srm">SRM</a> <a href="https://github.com/measles/srm">SRM2</a></footer>`,
			},
			{
				name: "repo URL misused inside link tag",
				html: `<link rel="stylesheet" href="https://github.com/measles/srm">`,
			},
			{
				name: "repo URL misused inside img tag",
				html: `<img src="https://github.com/measles/srm">`,
			},
		}

		for _, tc := range rejectedCases {
			t.Run(tc.name, func(t *testing.T) {
				if err := checkNoExternalAssets(tc.html); err == nil {
					t.Errorf("checkNoExternalAssets(%s) returned nil, want rejection", tc.name)
				}
			})
		}
	})
}

func TestWebMultiUserBookingVisibilityAndForceRelease(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	res, err := env.store.Create(ctx, "Shared Lab Node", "Multi-user web test", model.IconChip)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	bookPath := fmt.Sprintf("/ui/resources/%d/book", res.ID)
	releasePath := fmt.Sprintf("/ui/resources/%d/release", res.ID)

	adminCookies := env.loginWeb(t, apiAdminUser, apiAdminPass)
	admin2Cookies := env.loginWeb(t, apiAdmin2User, apiAdmin2Pass)
	userCookies := env.loginWeb(t, apiUserUser, apiUserPass)
	user2Cookies := env.loginWeb(t, apiUser2User, apiUser2Pass)

	// user books resource.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {"2h"}}, userCookies), "msg")

	// user2 sees "Booked by <strong>user</strong>" with NO Release button and gets 403 on POST release.
	user2Rec := env.doWeb(http.MethodGet, "/", nil, user2Cookies)
	if user2Rec.Code != http.StatusOK {
		t.Fatalf("user2 GET / status = %d, want 200", user2Rec.Code)
	}
	user2HTML := user2Rec.Body.String()
	for _, want := range []string{
		"Signed in as <strong>user2</strong>",
		"Booked by <strong>user</strong>",
	} {
		if !strings.Contains(user2HTML, want) {
			t.Errorf("user2 HTML missing %q", want)
		}
	}
	for _, forbidden := range []string{
		fmt.Sprintf(`action="%s"`, releasePath),
		">Release</button>",
		">Force Release</button>",
	} {
		if strings.Contains(user2HTML, forbidden) {
			t.Errorf("user2 HTML unexpectedly contains %q", forbidden)
		}
	}

	forbidRec := env.doWeb(http.MethodPost, releasePath, nil, user2Cookies)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("user2 POST %s status = %d, want 403", releasePath, forbidRec.Code)
	}
	stillUserBooked, err := env.store.Get(ctx, res.ID)
	if err != nil || stillUserBooked.State != model.StateBooked || stillUserBooked.Booking.BookedBy != apiUserUser {
		t.Fatalf("user booking altered after user2 forbidden release: %+v (err=%v)", stillUserBooked, err)
	}

	// user releases own booking.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, userCookies), "msg")

	// admin books resource.
	assertRedirectWithParam(t, env.doWeb(http.MethodPost, bookPath, url.Values{"duration": {"1h"}}, adminCookies), "msg")

	// admin sees "Release" (not "Force Release").
	adminRec := env.doWeb(http.MethodGet, "/", nil, adminCookies)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin GET / status = %d, want 200", adminRec.Code)
	}
	adminHTML := adminRec.Body.String()
	if !strings.Contains(adminHTML, fmt.Sprintf(`action="%s"`, releasePath)) || !strings.Contains(adminHTML, ">Release</button>") {
		t.Errorf("admin HTML missing Release button for own booking")
	}
	if strings.Contains(adminHTML, ">Force Release</button>") {
		t.Errorf("admin HTML should not show Force Release for own booking")
	}

	// admin2 sees "Force Release" and can release admin's booking.
	admin2Rec := env.doWeb(http.MethodGet, "/", nil, admin2Cookies)
	if admin2Rec.Code != http.StatusOK {
		t.Fatalf("admin2 GET / status = %d, want 200", admin2Rec.Code)
	}
	admin2HTML := admin2Rec.Body.String()
	for _, want := range []string{
		"Signed in as <strong>admin2</strong>",
		"Booked by <strong>admin</strong>",
		fmt.Sprintf(`action="%s"`, releasePath),
		">Force Release</button>",
	} {
		if !strings.Contains(admin2HTML, want) {
			t.Errorf("admin2 HTML missing %q", want)
		}
	}

	assertRedirectWithParam(t, env.doWeb(http.MethodPost, releasePath, nil, admin2Cookies), "msg")
	afterForce, err := env.store.Get(ctx, res.ID)
	if err != nil || afterForce.State != model.StateAvailable {
		t.Fatalf("after admin2 force-release got %+v (err=%v), want available", afterForce, err)
	}
}
