package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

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
			Admin:     config.Credentials{Username: "admin", Password: "admin-e2e-password"},
			User:      config.Credentials{Username: "user", Password: "user-e2e-password"},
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

func doHTTP(t *testing.T, client *http.Client, method, url, body, user, pass string) (int, http.Header, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do(%s %s): %v", method, url, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body(%s %s): %v", method, url, err)
	}
	return resp.StatusCode, resp.Header, data
}

func TestRunLifecycleAndPersistenceAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data", "e2e.db")
	cfg := testServerConfig(dbPath)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	// --- Server Instance 1 ---
	baseURL1, stop1 := startTestServer(t, cfg)

	// 1. Public GET /health -> 200 {"status":"ok"}
	code, _, body := doHTTP(t, client, http.MethodGet, baseURL1+"/health", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200 (body=%q)", code, string(body))
	}
	if !strings.Contains(string(body), `"ok"`) {
		t.Errorf("GET /health body = %q, want status ok", string(body))
	}

	// 2. GET / unauthenticated -> 401; authenticated -> 200 text/html
	code, _, _ = doHTTP(t, client, http.MethodGet, baseURL1+"/", "", "", "")
	if code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET / status = %d, want 401", code)
	}
	code, hdr, body := doHTTP(t, client, http.MethodGet, baseURL1+"/", "", cfg.Auth.User.Username, cfg.Auth.User.Password)
	if code != http.StatusOK {
		t.Fatalf("authenticated GET / status = %d, want 200", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(string(body), "Resource Manager") {
		t.Errorf("GET / HTML missing title")
	}

	// 3. Admin creates resource -> 201
	code, _, body = doHTTP(
		t, client, http.MethodPost, baseURL1+"/api/v1/resources",
		`{"name":"Rack Server 1","description":"Persistent e2e runner"}`,
		cfg.Auth.Admin.Username, cfg.Auth.Admin.Password,
	)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/v1/resources status = %d, want 201 (body=%q)", code, string(body))
	}
	var created model.Resource
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created resource: %v", err)
	}
	if created.ID <= 0 || created.Name != "Rack Server 1" {
		t.Fatalf("unexpected created resource: %+v", created)
	}

	// 4. User books resource -> 200
	bookURL := fmt.Sprintf("%s/api/v1/resources/%d/book", baseURL1, created.ID)
	code, _, body = doHTTP(
		t, client, http.MethodPost, bookURL,
		`{"duration":"2h"}`,
		cfg.Auth.User.Username, cfg.Auth.User.Password,
	)
	if code != http.StatusOK {
		t.Fatalf("POST /book status = %d, want 200 (body=%q)", code, string(body))
	}
	var booked model.Resource
	if err := json.Unmarshal(body, &booked); err != nil {
		t.Fatalf("unmarshal booked resource: %v", err)
	}
	if booked.State != model.StateBooked || booked.Booking == nil || booked.Booking.BookedBy != cfg.Auth.User.Username || booked.Booking.Duration != "2h" {
		t.Fatalf("unexpected booked resource: %+v", booked)
	}

	// 5. Graceful shutdown of Instance 1
	stop1()

	// --- Server Instance 2 (same SQLite file) ---
	baseURL2, stop2 := startTestServer(t, cfg)
	defer stop2()

	// Health check on restarted instance
	code, _, _ = doHTTP(t, client, http.MethodGet, baseURL2+"/health", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("restarted GET /health status = %d, want 200", code)
	}

	// Verify created & booked resource persisted verbatim across restart via JSON API
	code, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/api/v1/resources", "", cfg.Auth.User.Username, cfg.Auth.User.Password)
	if code != http.StatusOK {
		t.Fatalf("restarted GET /api/v1/resources status = %d, want 200", code)
	}
	var persisted []model.Resource
	if err := json.Unmarshal(body, &persisted); err != nil {
		t.Fatalf("unmarshal persisted list: %v", err)
	}
	if len(persisted) != 1 {
		t.Fatalf("persisted list len = %d, want 1", len(persisted))
	}
	got := persisted[0]
	if got.ID != created.ID || got.Name != "Rack Server 1" || got.Description != "Persistent e2e runner" {
		t.Errorf("persisted metadata mismatch: got %+v", got)
	}
	if got.State != model.StateBooked || got.Booking == nil {
		t.Fatalf("persisted resource lost booking state: %+v", got)
	}
	if got.Booking.BookedBy != cfg.Auth.User.Username || got.Booking.Duration != "2h" ||
		!got.Booking.BookedAt.Equal(booked.Booking.BookedAt) ||
		!got.Booking.BookedUntil.Equal(booked.Booking.BookedUntil) {
		t.Errorf("persisted booking mismatch: got %+v, want %+v", got.Booking, booked.Booking)
	}

	// Verify persisted booking is also rendered on HTML dashboard for admin (with Force Release)
	code, _, body = doHTTP(t, client, http.MethodGet, baseURL2+"/", "", cfg.Auth.Admin.Username, cfg.Auth.Admin.Password)
	if code != http.StatusOK {
		t.Fatalf("restarted admin GET / status = %d, want 200", code)
	}
	html := string(body)
	if !strings.Contains(html, "Rack Server 1") || !strings.Contains(html, "Force Release") {
		t.Errorf("restarted admin HTML dashboard missing persisted booked resource or Force Release button")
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
					Admin:     config.Credentials{Username: "admin", Password: "p1"},
					User:      config.Credentials{Username: "user", Password: "p2"},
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
			name: "short jwt_secret",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: shortSecret,
					Admin:     config.Credentials{Username: "admin", Password: "p1"},
					User:      config.Credentials{Username: "user", Password: "p2"},
				},
			},
		},
		{
			name: "colliding usernames",
			cfg: config.Config{
				ListenAddr: "127.0.0.1:0",
				DBPath:     validDB,
				Auth: config.AuthConfig{
					JWTSecret: testServerJWTSecret,
					Admin:     config.Credentials{Username: "same", Password: "p1"},
					User:      config.Credentials{Username: "same", Password: "p2"},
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
					Admin:     config.Credentials{Username: "admin", Password: "p1"},
					User:      config.Credentials{Username: "user", Password: "p2"},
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
