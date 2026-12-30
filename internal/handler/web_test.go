package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"resource-manager/internal/model"
)

func (e *testEnv) doForm(method, path string, form url.Values, username, password string) *httptest.ResponseRecorder {
	var body string
	if form != nil {
		body = form.Encode()
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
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

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodPost, "/ui/resources"},
		{http.MethodPost, "/ui/resources/1/edit"},
		{http.MethodPost, "/ui/resources/1/delete"},
		{http.MethodPost, "/ui/resources/1/book"},
		{http.MethodPost, "/ui/resources/1/release"},
	}

	for _, rt := range routes {
		t.Run("missing auth "+rt.method+" "+rt.path, func(t *testing.T) {
			rec := env.doForm(rt.method, rt.path, nil, "", "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Error("missing WWW-Authenticate header")
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Errorf("Content-Type = %q, want text/plain", ct)
			}
		})

		t.Run("wrong auth "+rt.method+" "+rt.path, func(t *testing.T) {
			rec := env.doForm(rt.method, rt.path, nil, apiUserUser, "bad-password")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
	}
}

func TestWebDashboardRenderingAndRoleVisibility(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Seed resources: one available, one booked by user, one booked by admin.
	rAvail, err := env.store.Create(ctx, "Lab Box Free", "Ready for use")
	if err != nil {
		t.Fatalf("Create(avail) error: %v", err)
	}
	rUserBooked, err := env.store.Create(ctx, "GPU Node User", "Lab GPU rig")
	if err != nil {
		t.Fatalf("Create(userBooked) error: %v", err)
	}
	rAdminBooked, err := env.store.Create(ctx, "Switch Admin", "Core lab switch")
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

	// Admin view: sees embedded CSS, zero external CDNs, admin badge, Add/Edit/Delete, Force Release on user's booking.
	adminRec := env.doForm(http.MethodGet, "/", nil, apiAdminUser, apiAdminPass)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin GET / status = %d, want 200", adminRec.Code)
	}
	if ct := adminRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	adminHTML := adminRec.Body.String()

	if !strings.Contains(adminHTML, "<style>") {
		t.Error("expected embedded <style> block in rendered HTML")
	}
	if strings.Contains(adminHTML, "http://") || strings.Contains(adminHTML, "https://") {
		t.Error("rendered HTML must not reference external CDN URLs (NFR-4)")
	}
	for _, want := range []string{
		"Signed in as <strong>admin</strong>",
		"badge-admin",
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

	// User view: sees user badge, Book on available, Release on own booking, NO Force Release, NO admin forms.
	userRec := env.doForm(http.MethodGet, "/", nil, apiUserUser, apiUserPass)
	if userRec.Code != http.StatusOK {
		t.Fatalf("user GET / status = %d, want 200", userRec.Code)
	}
	userHTML := userRec.Body.String()

	for _, want := range []string{
		"Signed in as <strong>user</strong>",
		"badge-user",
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

	// Advance clock past both leases -> GET / shows all resources available with Book forms.
	env.clock.Advance(2 * time.Hour)
	expiredHTML := env.doForm(http.MethodGet, "/", nil, apiUserUser, apiUserPass).Body.String()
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
	if _, err := env.store.Create(context.Background(), xssName, xssDesc); err != nil {
		t.Fatalf("Create(xss) error: %v", err)
	}

	xssMsg := `<script>alert("msg")</script>`
	xssErr := `<script>alert("err")</script>`
	path := "/?msg=" + url.QueryEscape(xssMsg) + "&err=" + url.QueryEscape(xssErr)

	// Test as admin (which also renders value="{{.Resource.Name}}" and value="{{.Resource.Description}}" in Edit forms).
	for _, creds := range [][2]string{{apiAdminUser, apiAdminPass}, {apiUserUser, apiUserPass}} {
		rec := env.doForm(http.MethodGet, path, nil, creds[0], creds[1])
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (%s) status = %d, want 200", path, creds[0], rec.Code)
		}
		body := rec.Body.String()

		if strings.Contains(body, "<script>") || strings.Contains(body, "<img src=x") {
			t.Fatalf("XSS payload was not escaped for %s in HTML response", creds[0])
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;name&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped resource name for %s", creds[0])
		}
		if !strings.Contains(body, "&lt;img src=x onerror=alert(&#34;desc&#34;)&gt;") {
			t.Errorf("expected HTML-escaped resource description for %s", creds[0])
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;msg&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped flash msg for %s", creds[0])
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#34;err&#34;)&lt;/script&gt;") {
			t.Errorf("expected HTML-escaped flash err for %s", creds[0])
		}
	}
}

func TestWebPRGAdminCRUDAndUserGuards(t *testing.T) {
	env := newTestEnv(t)

	// Admin creates resource -> 303 /?msg=...
	createRec := env.doForm(http.MethodPost, "/ui/resources", url.Values{
		"name":        {"Staging Runner 1"},
		"description": {"Lab rack 1"},
	}, apiAdminUser, apiAdminPass)
	loc := assertRedirectWithParam(t, createRec, "msg")

	// Follow PRG redirect -> flash banner and new resource visible.
	page := env.doForm(http.MethodGet, loc, nil, apiAdminUser, apiAdminPass)
	if page.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", loc, page.Code)
	}
	if !strings.Contains(page.Body.String(), "flash-ok") || !strings.Contains(page.Body.String(), "Staging Runner 1") {
		t.Errorf("followed page missing flash-ok or created resource")
	}

	// Empty name & duplicate name -> 303 /?err=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, "/ui/resources", url.Values{"name": {"   "}}, apiAdminUser, apiAdminPass), "err")
	assertRedirectWithParam(t, env.doForm(http.MethodPost, "/ui/resources", url.Values{"name": {"Staging Runner 1"}}, apiAdminUser, apiAdminPass), "err")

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
		rec := env.doForm(http.MethodPost, ep.path, ep.form, apiUserUser, apiUserPass)
		if rec.Code != http.StatusForbidden {
			t.Errorf("user POST %s status = %d, want 403", ep.path, rec.Code)
		}
	}

	// Admin edits resource -> 303 /?msg=...
	editLoc := assertRedirectWithParam(t, env.doForm(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", id), url.Values{
		"name":        {"Staging Runner 1B"},
		"description": {"Lab rack 2"},
	}, apiAdminUser, apiAdminPass), "msg")
	editPage := env.doForm(http.MethodGet, editLoc, nil, apiAdminUser, apiAdminPass)
	if !strings.Contains(editPage.Body.String(), "Staging Runner 1B") || !strings.Contains(editPage.Body.String(), "Lab rack 2") {
		t.Error("updated resource metadata not visible after PRG edit")
	}

	// Invalid edit inputs -> 303 /?err=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, fmt.Sprintf("/ui/resources/%d/edit", id), url.Values{"name": {""}}, apiAdminUser, apiAdminPass), "err")
	assertRedirectWithParam(t, env.doForm(http.MethodPost, "/ui/resources/abc/edit", url.Values{"name": {"Ok"}}, apiAdminUser, apiAdminPass), "err")

	// Admin deletes available resource -> 303 /?msg=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, fmt.Sprintf("/ui/resources/%d/delete", id), nil, apiAdminUser, apiAdminPass), "msg")
	remaining, err := env.store.List(context.Background())
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 resources after delete, got %d (err=%v)", len(remaining), err)
	}
}

func TestWebPRGBookingReleaseAndBookedDeleteGuard(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	res, err := env.store.Create(ctx, "Lab Switch 1", "Core")
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	bookPath := fmt.Sprintf("/ui/resources/%d/book", res.ID)
	releasePath := fmt.Sprintf("/ui/resources/%d/release", res.ID)
	editPath := fmt.Sprintf("/ui/resources/%d/edit", res.ID)
	deletePath := fmt.Sprintf("/ui/resources/%d/delete", res.ID)

	// Invalid duration -> 303 /?err=...
	for _, badDur := range []string{"", "0s", "-1h", "1d0", "notaduration"} {
		assertRedirectWithParam(t, env.doForm(http.MethodPost, bookPath, url.Values{"duration": {badDur}}, apiUserUser, apiUserPass), "err")
	}

	// User books with spoofed booked_by form field -> 303 /?msg=..., booked_by MUST be "user".
	bookLoc := assertRedirectWithParam(t, env.doForm(http.MethodPost, bookPath, url.Values{
		"duration":  {"2h"},
		"booked_by": {"admin"},
	}, apiUserUser, apiUserPass), "msg")
	got, err := env.store.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if got.State != model.StateBooked || got.Booking == nil || got.Booking.BookedBy != apiUserUser {
		t.Fatalf("after UI book got %+v, want booked by %q", got, apiUserUser)
	}
	bookPage := env.doForm(http.MethodGet, bookLoc, nil, apiUserUser, apiUserPass).Body.String()
	if !strings.Contains(bookPage, "Booked by <strong>user</strong>") || !strings.Contains(bookPage, "2h0m0s left") {
		t.Errorf("booked UI page missing expected lease details")
	}

	// Double-booking via UI -> 303 /?err=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, bookPath, url.Values{"duration": {"30m"}}, apiAdminUser, apiAdminPass), "err")

	// Admin can edit metadata while booked -> 303 /?msg=..., active booking preserved.
	assertRedirectWithParam(t, env.doForm(http.MethodPost, editPath, url.Values{
		"name":        {"Lab Switch 1 (Booked)"},
		"description": {"Still active"},
	}, apiAdminUser, apiAdminPass), "msg")
	afterEdit, err := env.store.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() after edit error: %v", err)
	}
	if afterEdit.Name != "Lab Switch 1 (Booked)" || afterEdit.State != model.StateBooked || afterEdit.Booking == nil || afterEdit.Booking.BookedBy != apiUserUser {
		t.Fatalf("edit while booked corrupted state: %+v", afterEdit)
	}

	// Admin delete while booked -> 303 /?err=... and resource remains intact.
	errLoc := assertRedirectWithParam(t, env.doForm(http.MethodPost, deletePath, nil, apiAdminUser, apiAdminPass), "err")
	errPage := env.doForm(http.MethodGet, errLoc, nil, apiAdminUser, apiAdminPass).Body.String()
	if !strings.Contains(errPage, "flash-err") {
		t.Error("expected flash-err banner after blocked delete")
	}
	if _, err := env.store.Get(ctx, res.ID); err != nil {
		t.Fatalf("resource was deleted despite active booking: %v", err)
	}

	// Admin force-releases user's booking -> 303 /?msg=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, releasePath, nil, apiAdminUser, apiAdminPass), "msg")
	afterForce, err := env.store.Get(ctx, res.ID)
	if err != nil || afterForce.State != model.StateAvailable {
		t.Fatalf("after admin force-release got %+v (err=%v), want available", afterForce, err)
	}

	// Admin books resource; non-admin user trying to release gets 403 Forbidden and booking stays intact.
	assertRedirectWithParam(t, env.doForm(http.MethodPost, bookPath, url.Values{"duration": {"1h"}}, apiAdminUser, apiAdminPass), "msg")
	forbidRec := env.doForm(http.MethodPost, releasePath, nil, apiUserUser, apiUserPass)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("user release admin booking status = %d, want 403", forbidRec.Code)
	}
	stillAdminBooked, err := env.store.Get(ctx, res.ID)
	if err != nil || stillAdminBooked.State != model.StateBooked || stillAdminBooked.Booking.BookedBy != apiAdminUser {
		t.Fatalf("admin booking altered after forbidden user release: %+v", stillAdminBooked)
	}

	// Admin releases own booking -> 303 /?msg=...; releasing again while available -> 303 /?err=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, releasePath, nil, apiAdminUser, apiAdminPass), "msg")
	assertRedirectWithParam(t, env.doForm(http.MethodPost, releasePath, nil, apiAdminUser, apiAdminPass), "err")

	// User books and releases own booking -> 303 /?msg=...
	assertRedirectWithParam(t, env.doForm(http.MethodPost, bookPath, url.Values{"duration": {"30m"}}, apiUserUser, apiUserPass), "msg")
	assertRedirectWithParam(t, env.doForm(http.MethodPost, releasePath, nil, apiUserUser, apiUserPass), "msg")
	finalState, err := env.store.Get(ctx, res.ID)
	if err != nil || finalState.State != model.StateAvailable {
		t.Fatalf("after owner release got %+v (err=%v), want available", finalState, err)
	}
}
