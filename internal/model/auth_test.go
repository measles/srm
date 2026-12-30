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

package model

import (
	"encoding/json"
	"testing"
)

func TestLoginRequestJSON(t *testing.T) {
	raw := `{"username":"admin","password":"secret-password"}`
	var req LoginRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("json.Unmarshal(LoginRequest) error = %v", err)
	}
	if req.Username != "admin" || req.Password != "secret-password" {
		t.Fatalf("decoded LoginRequest = %+v, want {Username:admin Password:secret-password}", req)
	}

	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("json.Marshal(LoginRequest) error = %v", err)
	}
	if string(encoded) != raw {
		t.Errorf("encoded LoginRequest = %s, want %s", string(encoded), raw)
	}
}

func TestRefreshRequestJSON(t *testing.T) {
	raw := `{"refresh_token":"hdr.payload.sig"}`
	var req RefreshRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("json.Unmarshal(RefreshRequest) error = %v", err)
	}
	if req.RefreshToken != "hdr.payload.sig" {
		t.Fatalf("decoded RefreshRequest = %+v, want RefreshToken=hdr.payload.sig", req)
	}

	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("json.Marshal(RefreshRequest) error = %v", err)
	}
	if string(encoded) != raw {
		t.Errorf("encoded RefreshRequest = %s, want %s", string(encoded), raw)
	}
}

func TestTokenResponseJSON(t *testing.T) {
	in := TokenResponse{
		AccessToken:      "access.jwt.token",
		RefreshToken:     "refresh.jwt.token",
		TokenType:        "Bearer",
		ExpiresIn:        900,
		RefreshExpiresIn: 7200,
	}

	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("json.Marshal(TokenResponse) error = %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("json.Unmarshal into map error = %v", err)
	}

	wantKeys := []string{"access_token", "refresh_token", "token_type", "expires_in", "refresh_expires_in"}
	if len(m) != len(wantKeys) {
		t.Fatalf("got %d JSON keys (%v), want %d (%v)", len(m), m, len(wantKeys), wantKeys)
	}
	if m["access_token"] != "access.jwt.token" {
		t.Errorf("access_token = %v, want access.jwt.token", m["access_token"])
	}
	if m["refresh_token"] != "refresh.jwt.token" {
		t.Errorf("refresh_token = %v, want refresh.jwt.token", m["refresh_token"])
	}
	if m["token_type"] != "Bearer" {
		t.Errorf("token_type = %v, want Bearer", m["token_type"])
	}
	if m["expires_in"] != float64(900) {
		t.Errorf("expires_in = %v, want 900", m["expires_in"])
	}
	if m["refresh_expires_in"] != float64(7200) {
		t.Errorf("refresh_expires_in = %v, want 7200", m["refresh_expires_in"])
	}

	var out TokenResponse
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("round-trip json.Unmarshal(TokenResponse) error = %v", err)
	}
	if out != in {
		t.Errorf("round-trip TokenResponse = %+v, want %+v", out, in)
	}
}
