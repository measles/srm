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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/auth"
	"resource-manager/internal/config"
	"resource-manager/internal/model"
)

func init() {
	gin.SetMode(gin.TestMode)
}

const testServerJWTSecret = "e2e-test-jwt-secret-at-least-32-bytes-long!"

func testServerConfig(dbPath string) config.Config {
	return config.Config{
		ListenAddr: "127.0.0.1:0",
		DBPath:     dbPath,
		Auth: config.AuthConfig{
			JWTSecret: testServerJWTSecret,
			Admins: []config.Credentials{
				{Username: "admin", Password: "admin-e2e-password"},
				{Username: "admin2", Password: "admin2-e2e-password"},
			},
			Users: []config.Credentials{
				{Username: "user", Password: "user-e2e-password"},
				{Username: "user2", Password: "user2-e2e-password"},
			},
		},
	}
}

func startTestServer(t *testing.T, cfg config.Config) (baseURL string, stop func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	doneCh := make(chan error, 1)

	go func() {
		doneCh <- run(ctx, cfg, func(addr string) {
			addrCh <- addr
		})
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case err := <-doneCh:
		cancel()
		t.Fatalf("server exited before listening: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for server to start listening")
	}

	stopped := false
	stopFn := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-doneCh:
			if err != nil {
				t.Errorf("server shutdown returned unexpected error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for graceful server shutdown")
		}
	}
	t.Cleanup(stopFn)

	return "http://" + addr, stopFn
}

func doHTTP(t *testing.T, client *http.Client, method, rawURL, contentType, body, bearerToken string, cookies []*http.Cookie) (int, http.Header, []*http.Cookie, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, rawURL, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do(%s %s): %v", method, rawURL, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body(%s %s): %v", method, rawURL, err)
	}
	return resp.StatusCode, resp.Header, resp.Cookies(), data
}

func apiLoginE2E(t *testing.T, client *http.Client, baseURL, username, password string) model.TokenResponse {
	t.Helper()
	payload, err := json.Marshal(model.LoginRequest{Username: username, Password: password})
	if err != nil {
		t.Fatalf("marshal login payload: %v", err)
	}
	code, _, _, body := doHTTP(t, client, http.MethodPost, baseURL+"/api/v1/auth/login", "application/json", string(payload), "", nil)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login (%s) status = %d, want 200 (body=%q)", username, code, string(body))
	}
	var tok model.TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("unmarshal TokenResponse: %v", err)
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" || tok.TokenType != "Bearer" {
		t.Fatalf("unexpected TokenResponse: %+v", tok)
	}
	return tok
}

func TestRunLifecycleAndPersistenceAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data", "e2e.db")
	cfg := testServerConfig(dbPath)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// --- Server Instance 1 ---
	baseURL1, stop1 := startTestServer(t, cfg)

	// 1. Public GET /health -> 200 {"status":"ok"}
	code, _, _, body := doHTTP(t, client, http.MethodGet, baseURL1+"/health", "", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200 (body=%q)", code, string(body))
	}
	if !strings.Contains(string(body), `"ok"`) {
		t.Errorf("GET /health body = %q, want status ok", string(body))
	}

	// 1b. Public SVG icon endpoints return 200 image/svg+xml without auth.
	for _, iconPath := range []string{
		"/favicon.svg",
		"/static/icons/site.svg",
		"/static/icons/admin.svg",
		"/static/icons/user.svg",
		"/static/icons/device-laptop.svg",
		"/static/icons/device-smartphone.svg",
		"/static/icons/device-chip.svg",
		"/static/icons/device-gear.svg",
	} {
		iconCode, iconHdr, _, iconBody := doHTTP(t, client, http.MethodGet, baseURL1+iconPath, "", "", "", nil)
		if iconCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", iconPath, iconCode)
		}
		if ct := iconHdr.Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
			t.Errorf("GET %s Content-Type = %q, want image/svg+xml", iconPath, ct)
		}
		if nosniff := iconHdr.Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", iconPath, nosniff)
		}
		if !strings.Contains(string(iconBody), "<svg") {
			t.Errorf("GET %s body does not contain <svg", iconPath)
		}
	}

	// 2. Unauthenticated GET / -> 303 /login; unauthenticated GET /api/v1/resources -> 401
	code, hdr, _, _ := doHTTP(t, client, http.MethodGet, baseURL1+"/", "", "", "", nil)
	if code != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("unauthenticated GET / status=%d location=%q, want 303 /login", code, hdr.Get("Location"))
	}
	code, hdr, _, _ = doHTTP(t, client, http.MethodGet, baseURL1+"/api/v1/resources", "", "", "", nil)
	if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != `Bearer realm="Resource Manager"` {
		t.Fatalf("unauthenticated GET /api/v1/resources status=%d www-auth=%q, want 401 Bearer", code, hdr.Get("WWW-Authenticate"))
	}

	// 3. Mint stateless JWT pairs via POST /api/v1/auth/login on Instance 1.
	adminTokens := apiLoginE2E(t, client, baseURL1, cfg.Auth.Admins[0].Username, cfg.Auth.Admins[0].Password)
	userTokens := apiLoginE2E(t, client, baseURL1, cfg.Auth.Users[0].Username, cfg.Auth.Users[0].Password)

	// 4. Admin creates resource with explicit "icon":"laptop" using Bearer JWT -> 201
	code, _, _, body = doHTTP(
		t, client, http.MethodPost, baseURL1+"/api/v1/resources",
		"application/json", `{"name":"Rack Server 1","description":"Persistent e2e runner","icon":"laptop"}`,
		adminTokens.AccessToken, nil,
	)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/v1/resources status = %d, want 201 (body=%q)", code, string(body))
	}
	var created model.Resource
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created resource: %v", err)
	}
	if created.ID <= 0 || created.Name != "Rack Server 1" || created.Icon != model.IconLaptop {
		t.Fatalf("unexpected created resource: %+v", created)
	}

	// 5. User books resource using Bearer JWT -> 200
	bookURL := fmt.Sprintf("%s/api/v1/resources/%d/book", baseURL1, created.ID)
	code, _, _, body = doHTTP(
		t, client, http.MethodPost, bookURL,
		"application/json", `{"duration":"2h"}`,
		userTokens.AccessToken, nil,
	)
	if code != http.StatusOK {
		t.Fatalf("POST /book status = %d, want 200 (body=%q)", code, string(body))
	}
	var booked model.Resource
	if err := json.Unmarshal(body, &booked); err != nil {
		t.Fatalf("unmarshal booked resource: %v", err)
	}
	if booked.State != model.StateBooked || booked.Booking == nil || booked.Booking.BookedBy != cfg.Auth.Users[0].Username || booked.Booking.Duration != "2h" {
		t.Fatalf("unexpected booked resource: %+v", booked)
	}

	// 6. Graceful shutdown of Instance 1
	stop1()

	// --- Server Instance 2 (same SQLite file & jwt_secret) ---
	baseURL2, stop2 := startTestServer(t, cfg)
	defer stop2()

	// Health check and public login page icons on restarted instance
	code, _, _, _ = doHTTP(t, client, http.MethodGet, baseURL2+"/health", "", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("restarted GET /health status = %d, want 200", code)
	}
	code, _, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/login", "", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("restarted GET /login status = %d, want 200", code)
	}
	loginHTML := string(body)
	if !strings.HasPrefix(loginHTML, "<!DOCTYPE html>") {
		t.Errorf("restarted GET /login does not start with <!DOCTYPE html>")
	}
	if strings.Contains(loginHTML, "GNU General Public License") {
		t.Errorf("restarted GET /login unexpectedly leaked license HTML comment in rendered output")
	}
	for _, want := range []string{
		`<link rel="icon" type="image/svg+xml" href="/favicon.svg">`,
		`src="/static/icons/site.svg"`,
		`<footer class="site-footer">`,
		`&copy; 2026`,
		`href="https://github.com/measles/srm"`,
		`rel="noopener noreferrer"`,
		`>Simple Resource Manager</a>`,
	} {
		if !strings.Contains(loginHTML, want) {
			t.Errorf("restarted GET /login missing %q", want)
		}
	}

	// 7. Stateless JWT minted by Instance 1 STILL works across restart on Instance 2,
	// and persisted resource + icon + booking are returned verbatim!
	code, _, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/api/v1/resources", "", "", userTokens.AccessToken, nil)
	if code != http.StatusOK {
		t.Fatalf("restarted GET /api/v1/resources with pre-restart JWT status = %d, want 200 (body=%q)", code, string(body))
	}
	var persisted []model.Resource
	if err := json.Unmarshal(body, &persisted); err != nil {
		t.Fatalf("unmarshal persisted list: %v", err)
	}
	if len(persisted) != 1 {
		t.Fatalf("persisted list len = %d, want 1", len(persisted))
	}
	got := persisted[0]
	if got.ID != created.ID || got.Name != "Rack Server 1" || got.Description != "Persistent e2e runner" || got.Icon != model.IconLaptop {
		t.Errorf("persisted metadata/icon mismatch: got %+v", got)
	}
	if got.State != model.StateBooked || got.Booking == nil {
		t.Fatalf("persisted resource lost booking state: %+v", got)
	}
	if got.Booking.BookedBy != cfg.Auth.Users[0].Username || got.Booking.Duration != "2h" ||
		!got.Booking.BookedAt.Equal(booked.Booking.BookedAt) ||
		!got.Booking.BookedUntil.Equal(booked.Booking.BookedUntil) {
		t.Errorf("persisted booking mismatch: got %+v, want %+v", got.Booking, booked.Booking)
	}

	// 8. Admin signs in via HTML Web UI POST /login on Instance 2, receives HttpOnly JWT cookies,
	// and views dashboard with persisted booking, icons, Force Release, and Log off button.
	loginForm := url.Values{
		"username": {cfg.Auth.Admins[0].Username},
		"password": {cfg.Auth.Admins[0].Password},
	}.Encode()
	code, hdr, adminCookies, _ := doHTTP(
		t, client, http.MethodPost, baseURL2+"/login",
		"application/x-www-form-urlencoded", loginForm, "", nil,
	)
	if code != http.StatusSeeOther || hdr.Get("Location") != "/" {
		t.Fatalf("POST /login status=%d location=%q, want 303 /", code, hdr.Get("Location"))
	}
	if len(adminCookies) < 2 {
		t.Fatalf("POST /login returned %d cookies, want 2 JWT cookies", len(adminCookies))
	}

	code, hdr, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/", "", "", "", adminCookies)
	if code != http.StatusOK {
		t.Fatalf("restarted admin GET / status = %d, want 200", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html", ct)
	}
	html := string(body)
	if !strings.HasPrefix(html, "<!DOCTYPE html>") {
		t.Errorf("restarted admin GET / does not start with <!DOCTYPE html>")
	}
	if strings.Contains(html, "GNU General Public License") {
		t.Errorf("restarted admin GET / unexpectedly leaked license HTML comment in rendered output")
	}
	for _, want := range []string{
		"Resource Manager",
		"Rack Server 1",
		"Force Release",
		"Log off",
		`action="/ui/logout"`,
		`<link rel="icon" type="image/svg+xml" href="/favicon.svg">`,
		`src="/static/icons/site.svg"`,
		`src="/static/icons/admin.svg"`,
		`src="/static/icons/device-laptop.svg"`,
		`<input type="radio" name="icon" value="laptop" checked>`,
		`<footer class="site-footer">`,
		`&copy; 2026`,
		`href="https://github.com/measles/srm"`,
		`rel="noopener noreferrer"`,
		`>Simple Resource Manager</a>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("restarted admin HTML dashboard missing %q", want)
		}
	}
	if strings.Contains(html, `src="/static/icons/user.svg"`) {
		t.Error("restarted admin HTML dashboard must not render user.svg")
	}

	// Verify user HTML dashboard also renders user.svg + persisted device-laptop.svg over real TCP.
	userLoginForm := url.Values{
		"username": {cfg.Auth.Users[0].Username},
		"password": {cfg.Auth.Users[0].Password},
	}.Encode()
	code, hdr, userCookies, _ := doHTTP(
		t, client, http.MethodPost, baseURL2+"/login",
		"application/x-www-form-urlencoded", userLoginForm, "", nil,
	)
	if code != http.StatusSeeOther || hdr.Get("Location") != "/" {
		t.Fatalf("user POST /login status=%d location=%q, want 303 /", code, hdr.Get("Location"))
	}
	code, _, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/", "", "", "", userCookies)
	if code != http.StatusOK {
		t.Fatalf("restarted user GET / status = %d, want 200", code)
	}
	userHTML := string(body)
	for _, want := range []string{
		`src="/static/icons/site.svg"`,
		`src="/static/icons/user.svg"`,
		`src="/static/icons/device-laptop.svg"`,
		`<footer class="site-footer">`,
		`&copy; 2026`,
		`href="https://github.com/measles/srm"`,
		`rel="noopener noreferrer"`,
		`>Simple Resource Manager</a>`,
	} {
		if !strings.Contains(userHTML, want) {
			t.Errorf("restarted user HTML dashboard missing %q", want)
		}
	}
	if strings.Contains(userHTML, `src="/static/icons/admin.svg"`) {
		t.Error("restarted user HTML dashboard must not render admin.svg")
	}

	// 9. Admin logs off via POST /ui/logout -> clears both JWT cookies & redirects 303 /login?msg=Signed+out.
	code, hdr, logoutCookies, _ := doHTTP(t, client, http.MethodPost, baseURL2+"/ui/logout", "", "", "", adminCookies)
	if code != http.StatusSeeOther || hdr.Get("Location") != "/login?msg=Signed+out" {
		t.Fatalf("POST /ui/logout status=%d location=%q, want 303 /login?msg=Signed+out", code, hdr.Get("Location"))
	}
	var clearedAccess, clearedRefresh bool
	for _, ck := range logoutCookies {
		if ck.Name == auth.AccessCookieName && ck.MaxAge == -1 {
			clearedAccess = true
		}
		if ck.Name == auth.RefreshCookieName && ck.MaxAge == -1 {
			clearedRefresh = true
		}
	}
	if !clearedAccess || !clearedRefresh {
		t.Errorf("POST /ui/logout did not clear both JWT cookies: %+v", logoutCookies)
	}

	// 10. Multi-user authorization across restart: user2 cannot release user's persisted booking;
	// admin2 can force-release it.
	user2Tokens := apiLoginE2E(t, client, baseURL2, cfg.Auth.Users[1].Username, cfg.Auth.Users[1].Password)
	admin2Tokens := apiLoginE2E(t, client, baseURL2, cfg.Auth.Admins[1].Username, cfg.Auth.Admins[1].Password)
	releaseURL := fmt.Sprintf("%s/api/v1/resources/%d/release", baseURL2, created.ID)

	code, _, _, body = doHTTP(t, client, http.MethodPost, releaseURL, "", "", user2Tokens.AccessToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("user2 release of persisted user booking status = %d, want 403 (body=%q)", code, string(body))
	}

	code, _, _, body = doHTTP(t, client, http.MethodPost, releaseURL, "", "", admin2Tokens.AccessToken, nil)
	if code != http.StatusOK {
		t.Fatalf("admin2 force-release of persisted user booking status = %d, want 200 (body=%q)", code, string(body))
	}
	var forceReleased model.Resource
	if err := json.Unmarshal(body, &forceReleased); err != nil {
		t.Fatalf("unmarshal force-released resource: %v", err)
	}
	if forceReleased.State != model.StateAvailable || forceReleased.Booking != nil {
		t.Fatalf("expected available after admin2 force-release, got %+v", forceReleased)
	}
}

func TestRunInvalidConfigAndListenErrors(t *testing.T) {
	validDB := filepath.Join(t.TempDir(), "test.db")
	const shortSecret = "SHORT-E2E-JWT-SECRET-31-BYTES!!"

	cases := []struct {
		name string
		cfg  config.Config
	}{
		{
			name: "empty listen_addr",
			cfg: config.Config{
				ListenAddr: "",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Admins:    []config.Credentials{{Username: "admin", Password: "p1"}},
					Users:     []config.Credentials{{Username: "user", Password: "p2"}},
				},
			},
		},
		{
			name: "empty credentials",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth:       config.AuthConfig{},
			},
		},
		{
			name: "zero admins",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Users:     []config.Credentials{{Username: "user", Password: "p2"}},
				},
			},
		},
		{
			name: "short jwt_secret",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: shortSecret,
					Admins:    []config.Credentials{{Username: "admin", Password: "p1"}},
					Users:     []config.Credentials{{Username: "user", Password: "p2"}},
				},
			},
		},
		{
			name: "colliding usernames across roles",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Admins:    []config.Credentials{{Username: "same", Password: "p1"}},
					Users:     []config.Credentials{{Username: "same", Password: "p2"}},
				},
			},
		},
		{
			name: "colliding usernames within admins",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Admins: []config.Credentials{
						{Username: "dup-admin", Password: "p1"},
						{Username: "dup-admin", Password: "p2"},
					},
				},
			},
		},
		{
			name: "invalid listen port",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:99999",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Admins:    []config.Credentials{{Username: "admin", Password: "p1"}},
					Users:     []config.Credentials{{Username: "user", Password: "p2"}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := run(ctx, tc.cfg, nil)
			if err == nil {
				t.Fatalf("run(%s) expected error, got nil", tc.name)
			}
			// Verify no plaintext password or jwt_secret leaked in error string.
			for _, secret := range []string{"p1", "p2", testServerJWTSecret, shortSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked sensitive secret %q: %q", secret, err.Error())
				}
			}
		})
	}
}

func TestRunPreCanceledContext(t *testing.T) {
	cfg := testServerConfig(filepath.Join(t.TempDir(), "precancel.db"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, nil)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run(pre-canceled ctx) returned unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run(pre-canceled ctx) hung instead of shutting down cleanly")
	}
}

const expectedGPLv3Notice = `Simple Resource Manager
Copyright (C) 2026  Andrej Zacharevicz

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.`

func stripLineCommentPrefix(lines []string, prefix string) (string, error) {
	out := make([]string, len(lines))
	for i, line := range lines {
		switch {
		case line == prefix:
			out[i] = ""
		case strings.HasPrefix(line, prefix+" "):
			out[i] = strings.TrimPrefix(line, prefix+" ")
		default:
			return "", fmt.Errorf("line %d (%q) does not have expected %q comment prefix", i+1, line, prefix)
		}
	}
	return strings.Join(out, "\n"), nil
}

func TestSourceFilesGPLv3LicenseHeaders(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("failed to locate repository root at %q: %v", repoRoot, err)
	}

	noticeLines := strings.Split(expectedGPLv3Notice, "\n")
	noticeLen := len(noticeLines)

	var files []string
	for _, rootFile := range []string{"Makefile", "Dockerfile"} {
		files = append(files, rootFile)
	}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	counts := map[string]int{}
	for _, rel := range files {
		rel := rel
		t.Run(rel, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(repoRoot, rel))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			content := string(data)
			if strings.Contains(content, "\r\n") {
				t.Fatalf("%s: unexpected CRLF line endings", rel)
			}
			lines := strings.Split(content, "\n")

			base := filepath.Base(rel)
			ext := filepath.Ext(rel)

			switch {
			case ext == ".go":
				counts[".go"]++
				if len(lines) < noticeLen+2 {
					t.Fatalf("%s: too short (%d lines) to contain GPLv3 header", rel, len(lines))
				}
				got, err := stripLineCommentPrefix(lines[:noticeLen], "//")
				if err != nil {
					t.Fatalf("%s: %v", rel, err)
				}
				if got != expectedGPLv3Notice {
					t.Errorf("%s: GPLv3 header mismatch:\ngot:\n%s\n\nwant:\n%s", rel, got, expectedGPLv3Notice)
				}
				if lines[noticeLen] != "" {
					t.Errorf("%s: line %d = %q, want blank line separating license header from package clause", rel, noticeLen+1, lines[noticeLen])
				}

			case base == "Makefile":
				counts["Makefile"]++
				if len(lines) < noticeLen+1 {
					t.Fatalf("%s: too short (%d lines) to contain GPLv3 header", rel, len(lines))
				}
				got, err := stripLineCommentPrefix(lines[:noticeLen], "#")
				if err != nil {
					t.Fatalf("%s: %v", rel, err)
				}
				if got != expectedGPLv3Notice {
					t.Errorf("%s: GPLv3 header mismatch:\ngot:\n%s\n\nwant:\n%s", rel, got, expectedGPLv3Notice)
				}
				if lines[noticeLen] != "" {
					t.Errorf("%s: line %d = %q, want blank line after license header", rel, noticeLen+1, lines[noticeLen])
				}

			case base == "Dockerfile":
				counts["Dockerfile"]++
				if len(lines) < noticeLen+2 {
					t.Fatalf("%s: too short (%d lines) to contain syntax directive and GPLv3 header", rel, len(lines))
				}
				if lines[0] != "# syntax=docker/dockerfile:1" {
					t.Errorf("%s: line 1 = %q, want %q", rel, lines[0], "# syntax=docker/dockerfile:1")
				}
				got, err := stripLineCommentPrefix(lines[1:1+noticeLen], "#")
				if err != nil {
					t.Fatalf("%s: %v", rel, err)
				}
				if got != expectedGPLv3Notice {
					t.Errorf("%s: GPLv3 header mismatch:\ngot:\n%s\n\nwant:\n%s", rel, got, expectedGPLv3Notice)
				}
				if lines[1+noticeLen] != "" {
					t.Errorf("%s: line %d = %q, want blank line after license header", rel, 2+noticeLen, lines[1+noticeLen])
				}

			case ext == ".html":
				counts[".html"]++
				if len(lines) < noticeLen+3 {
					t.Fatalf("%s: too short (%d lines) to contain DOCTYPE and GPLv3 header", rel, len(lines))
				}
				if lines[0] != "<!DOCTYPE html>" {
					t.Errorf("%s: line 1 = %q, want %q", rel, lines[0], "<!DOCTYPE html>")
				}
				if lines[1] != "<!--" {
					t.Errorf("%s: line 2 = %q, want %q", rel, lines[1], "<!--")
				}
				if lines[2+noticeLen] != "-->" {
					t.Errorf("%s: line %d = %q, want %q", rel, 3+noticeLen, lines[2+noticeLen], "-->")
				}
				got := strings.Join(lines[2:2+noticeLen], "\n")
				if got != expectedGPLv3Notice {
					t.Errorf("%s: GPLv3 header mismatch:\ngot:\n%s\n\nwant:\n%s", rel, got, expectedGPLv3Notice)
				}

			case ext == ".svg":
				counts[".svg"]++
				if len(lines) < noticeLen+3 {
					t.Fatalf("%s: too short (%d lines) to contain GPLv3 header and <svg>", rel, len(lines))
				}
				if lines[0] != "<!--" {
					t.Errorf("%s: line 1 = %q, want %q", rel, lines[0], "<!--")
				}
				if lines[1+noticeLen] != "-->" {
					t.Errorf("%s: line %d = %q, want %q", rel, 2+noticeLen, lines[1+noticeLen], "-->")
				}
				got := strings.Join(lines[1:1+noticeLen], "\n")
				if got != expectedGPLv3Notice {
					t.Errorf("%s: GPLv3 header mismatch:\ngot:\n%s\n\nwant:\n%s", rel, got, expectedGPLv3Notice)
				}
				if !strings.HasPrefix(lines[2+noticeLen], "<svg ") {
					t.Errorf("%s: line %d = %q, want <svg ...> root element", rel, 3+noticeLen, lines[2+noticeLen])
				}

			default:
				t.Errorf("%s: unhandled source file type under cmd/ or internal/; add GPLv3 header check", rel)
			}
		})
	}

	if counts[".go"] < 24 {
		t.Errorf("checked %d .go files, want at least 24 (12 production + 12 test)", counts[".go"])
	}
	if counts[".html"] < 2 {
		t.Errorf("checked %d .html files, want at least 2", counts[".html"])
	}
	if counts[".svg"] < 7 {
		t.Errorf("checked %d .svg files, want at least 7", counts[".svg"])
	}
	if counts["Makefile"] != 1 || counts["Dockerfile"] != 1 {
		t.Errorf("unexpected root build file counts: Makefile=%d Dockerfile=%d", counts["Makefile"], counts["Dockerfile"])
	}
}
