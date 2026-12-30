package handler

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type svgElement struct {
	Name  string
	Attrs map[string]string
}

// parseSVGElements strictly decodes an SVG document with encoding/xml and returns
// all start elements in document order along with their attributes.
func parseSVGElements(t *testing.T, name string, data []byte) []svgElement {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(data))
	var elems []svgElement
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s: invalid XML/SVG: %v", name, err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			attrs := make(map[string]string, len(se.Attr))
			for _, a := range se.Attr {
				key := a.Name.Local
				if a.Name.Space != "" {
					key = a.Name.Space + ":" + a.Name.Local
				}
				attrs[key] = a.Value
			}
			elems = append(elems, svgElement{
				Name:  se.Name.Local,
				Attrs: attrs,
			})
		}
	}
	if len(elems) == 0 {
		t.Fatalf("%s: decoded 0 XML elements", name)
	}
	return elems
}

func assertSVGResponseHeaders(t *testing.T, rec *httptest.ResponseRecorder, path string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want %d (body=%q)", path, rec.Code, http.StatusOK, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/svg+xml; charset=utf-8" {
		t.Errorf("GET %s: Content-Type = %q, want %q", path, ct, "image/svg+xml; charset=utf-8")
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("GET %s: X-Content-Type-Options = %q, want %q", path, nosniff, "nosniff")
	}
	cc := rec.Header().Get("Cache-Control")
	if cc == "" || !strings.Contains(cc, "public") || !strings.Contains(cc, "max-age=") {
		t.Errorf("GET %s: Cache-Control = %q, want public max-age directive", path, cc)
	}
	if cookies := rec.Result().Cookies(); len(cookies) != 0 {
		t.Errorf("GET %s: unexpected Set-Cookie headers on public static route: %+v", path, cookies)
	}
}

func TestFaviconRoutePublicAndIdenticalToSiteIcon(t *testing.T) {
	env := newTestEnv(t)

	// Public unauthenticated request to /favicon.svg (no cookies, no Authorization header).
	favReq := httptest.NewRequest(http.MethodGet, "/favicon.svg", nil)
	favRec := httptest.NewRecorder()
	env.router.ServeHTTP(favRec, favReq)
	assertSVGResponseHeaders(t, favRec, "/favicon.svg")

	// Public unauthenticated request to /static/icons/site.svg.
	siteReq := httptest.NewRequest(http.MethodGet, "/static/icons/site.svg", nil)
	siteRec := httptest.NewRecorder()
	env.router.ServeHTTP(siteRec, siteReq)
	assertSVGResponseHeaders(t, siteRec, "/static/icons/site.svg")

	if !bytes.Equal(favRec.Body.Bytes(), siteRec.Body.Bytes()) {
		t.Fatalf("/favicon.svg body (%d bytes) is not byte-identical to /static/icons/site.svg (%d bytes)",
			favRec.Body.Len(), siteRec.Body.Len())
	}
}

func TestStaticIconsPublicAccessAndSpecifications(t *testing.T) {
	env := newTestEnv(t)

	specs := []struct {
		name           string
		wantBg         string
		wantFgColors   []string
		wantShapeElems []string
	}{
		{
			name:           "site.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#4b5563", "#111827"},
			wantShapeElems: []string{"rect", "circle", "path"},
		},
		{
			name:           "user.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#000000"},
			wantShapeElems: []string{"rect", "circle", "path"},
		},
		{
			name:           "admin.svg",
			wantBg:         "#e5e7eb",
			wantFgColors:   []string{"#dc2626"},
			wantShapeElems: []string{"rect", "circle", "path"},
		},
		{
			name:           "device-laptop.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#111827"},
			wantShapeElems: []string{"rect", "path"},
		},
		{
			name:           "device-smartphone.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#111827"},
			wantShapeElems: []string{"rect", "line", "circle"},
		},
		{
			name:           "device-chip.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#111827"},
			wantShapeElems: []string{"rect", "line", "circle"},
		},
		{
			name:           "device-gear.svg",
			wantBg:         "#ffffff",
			wantFgColors:   []string{"#111827"},
			wantShapeElems: []string{"rect", "circle"},
		},
	}

	// Ensure the embedded directory and allowlist match the exact 7 icons.
	entries, err := fs.ReadDir(staticIconsFS, "static/icons")
	if err != nil {
		t.Fatalf("fs.ReadDir(static/icons) error: %v", err)
	}
	if len(entries) != len(specs) {
		t.Errorf("embedded static/icons file count = %d, want %d", len(entries), len(specs))
	}
	if len(allowedIcons) != len(specs) {
		t.Errorf("allowedIcons count = %d, want %d", len(allowedIcons), len(specs))
	}

	parsedByName := make(map[string][]svgElement, len(specs))

	for _, tc := range specs {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			path := "/static/icons/" + tc.name
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			env.router.ServeHTTP(rec, req)

			assertSVGResponseHeaders(t, rec, path)

			body := rec.Body.Bytes()
			elems := parseSVGElements(t, tc.name, body)
			parsedByName[tc.name] = elems

			// Validate root <svg> element.
			root := elems[0]
			if root.Name != "svg" {
				t.Fatalf("%s: root element = <%s>, want <svg>", tc.name, root.Name)
			}
			if root.Attrs["xmlns"] != "http://www.w3.org/2000/svg" {
				t.Errorf("%s: xmlns = %q, want %q", tc.name, root.Attrs["xmlns"], "http://www.w3.org/2000/svg")
			}
			if root.Attrs["viewBox"] != "0 0 64 64" {
				t.Errorf("%s: viewBox = %q, want %q", tc.name, root.Attrs["viewBox"], "0 0 64 64")
			}
			if root.Attrs["role"] != "img" {
				t.Errorf("%s: role = %q, want %q", tc.name, root.Attrs["role"], "img")
			}
			if strings.TrimSpace(root.Attrs["aria-label"]) == "" {
				t.Errorf("%s: missing non-empty aria-label", tc.name)
			}

			// First child must be the full-bleed background <rect>.
			if len(elems) < 2 {
				t.Fatalf("%s: expected background <rect> and foreground shapes, got %d elements", tc.name, len(elems))
			}
			bg := elems[1]
			if bg.Name != "rect" || bg.Attrs["width"] != "64" || bg.Attrs["height"] != "64" {
				t.Errorf("%s: background element = <%s width=%q height=%q>, want <rect width=\"64\" height=\"64\">",
					tc.name, bg.Name, bg.Attrs["width"], bg.Attrs["height"])
			}
			if !strings.EqualFold(bg.Attrs["fill"], tc.wantBg) {
				t.Errorf("%s: background fill = %q, want %q", tc.name, bg.Attrs["fill"], tc.wantBg)
			}

			// Collect foreground colors and shape element names (excluding root and background rect).
			seenColors := make(map[string]bool)
			seenShapes := make(map[string]bool)
			for _, el := range elems[2:] {
				seenShapes[el.Name] = true
				if fill := strings.ToLower(el.Attrs["fill"]); fill != "" {
					seenColors[fill] = true
				}
				if stroke := strings.ToLower(el.Attrs["stroke"]); stroke != "" {
					seenColors[stroke] = true
				}
			}
			for _, wantColor := range tc.wantFgColors {
				if !seenColors[strings.ToLower(wantColor)] {
					t.Errorf("%s: expected foreground color %q in SVG shapes (seen=%v)", tc.name, wantColor, seenColors)
				}
			}
			for _, wantShape := range tc.wantShapeElems {
				if !seenShapes[wantShape] && bg.Name != wantShape {
					t.Errorf("%s: expected shape element <%s> (seen=%v)", tc.name, wantShape, seenShapes)
				}
			}
		})
	}

	// Verify admin.svg and user.svg share the exact same head-and-shoulders silhouette
	// with distinct color palettes (white bg + black figure vs light-gray bg + scarlet figure).
	t.Run("admin and user share identical head and shoulders silhouette", func(t *testing.T) {
		userElems := parsedByName["user.svg"]
		adminElems := parsedByName["admin.svg"]
		if len(userElems) != len(adminElems) {
			t.Fatalf("element count mismatch: user.svg has %d, admin.svg has %d", len(userElems), len(adminElems))
		}
		if len(userElems) != 4 {
			t.Fatalf("expected 4 elements (<svg>, bg <rect>, head <circle>, shoulders <path>), got %d", len(userElems))
		}

		// Background rect differs only in fill (#ffffff vs #e5e7eb).
		if userElems[1].Attrs["fill"] != "#ffffff" || adminElems[1].Attrs["fill"] != "#e5e7eb" {
			t.Errorf("background fills = (user=%q, admin=%q), want (#ffffff, #e5e7eb)",
				userElems[1].Attrs["fill"], adminElems[1].Attrs["fill"])
		}

		// Head <circle> has identical geometry and expected fills (#000000 vs #dc2626).
		uHead, aHead := userElems[2], adminElems[2]
		if uHead.Name != "circle" || aHead.Name != "circle" {
			t.Fatalf("head elements = (<%s>, <%s>), want (<circle>, <circle>)", uHead.Name, aHead.Name)
		}
		for _, attr := range []string{"cx", "cy", "r"} {
			if uHead.Attrs[attr] == "" || uHead.Attrs[attr] != aHead.Attrs[attr] {
				t.Errorf("head circle %s mismatch: user=%q, admin=%q", attr, uHead.Attrs[attr], aHead.Attrs[attr])
			}
		}
		if uHead.Attrs["fill"] != "#000000" || aHead.Attrs["fill"] != "#dc2626" {
			t.Errorf("head fills = (user=%q, admin=%q), want (#000000, #dc2626)",
				uHead.Attrs["fill"], aHead.Attrs["fill"])
		}

		// Shoulders <path> has identical path data `d` and expected fills (#000000 vs #dc2626).
		uShoulders, aShoulders := userElems[3], adminElems[3]
		if uShoulders.Name != "path" || aShoulders.Name != "path" {
			t.Fatalf("shoulders elements = (<%s>, <%s>), want (<path>, <path>)", uShoulders.Name, aShoulders.Name)
		}
		if uShoulders.Attrs["d"] == "" || uShoulders.Attrs["d"] != aShoulders.Attrs["d"] {
			t.Errorf("shoulders path d mismatch:\n  user:  %q\n  admin: %q", uShoulders.Attrs["d"], aShoulders.Attrs["d"])
		}
		if uShoulders.Attrs["fill"] != "#000000" || aShoulders.Attrs["fill"] != "#dc2626" {
			t.Errorf("shoulders fills = (user=%q, admin=%q), want (#000000, #dc2626)",
				uShoulders.Attrs["fill"], aShoulders.Attrs["fill"])
		}
	})
}

func TestStaticIconsSecurityNoScriptsOrExternalURLs(t *testing.T) {
	env := newTestEnv(t)

	const allowedSVGNS = "http://www.w3.org/2000/svg"
	forbiddenTags := map[string]bool{
		"script":        true,
		"foreignobject": true,
		"iframe":        true,
		"object":        true,
		"embed":         true,
		"image":         true,
		"a":             true,
		"style":         true,
	}
	urlPattern := regexp.MustCompile(`(?i)(https?://[^\s"'<>]+|javascript:|data:|//[^\s"'<>]+)`)

	for name := range allowedIcons {
		name := name
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/static/icons/"+name, nil)
			rec := httptest.NewRecorder()
			env.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /static/icons/%s status = %d, want 200", name, rec.Code)
			}

			raw := rec.Body.String()
			if strings.Contains(strings.ToLower(raw), "<script") {
				t.Errorf("%s: contains <script tag", name)
			}

			// Verify no external URLs, javascript:, data:, or protocol-relative URLs
			// anywhere in the raw SVG except the standard SVG XML namespace.
			for _, match := range urlPattern.FindAllString(raw, -1) {
				if match != allowedSVGNS {
					t.Errorf("%s: disallowed URL or scheme %q found in SVG", name, match)
				}
			}

			// Walk every XML token to catch forbidden elements, event handlers, and hrefs.
			dec := xml.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
			for {
				tok, err := dec.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("%s: XML decode error: %v", name, err)
				}
				switch v := tok.(type) {
				case xml.StartElement:
					tag := strings.ToLower(v.Name.Local)
					if forbiddenTags[tag] {
						t.Errorf("%s: forbidden SVG/HTML element <%s>", name, v.Name.Local)
					}
					for _, attr := range v.Attr {
						attrName := strings.ToLower(attr.Name.Local)
						if strings.HasPrefix(attrName, "on") {
							t.Errorf("%s: forbidden event handler attribute %q on <%s>", name, attr.Name.Local, v.Name.Local)
						}
						if attrName == "href" || attrName == "src" {
							t.Errorf("%s: unexpected external reference attribute %q=%q on <%s>", name, attr.Name.Local, attr.Value, v.Name.Local)
						}
						if attrName != "xmlns" && urlPattern.MatchString(attr.Value) {
							t.Errorf("%s: unexpected URL in attribute %s=%q", name, attr.Name.Local, attr.Value)
						}
					}
				case xml.ProcInst:
					t.Errorf("%s: unexpected XML processing instruction <?%s?>", name, v.Target)
				case xml.Directive:
					t.Errorf("%s: unexpected XML directive (e.g. DOCTYPE/ENTITY): %q", name, string(v))
				}
			}
		})
	}
}

func TestStaticIconsNotFoundAndPathTraversal(t *testing.T) {
	env := newTestEnv(t)

	cases := []struct {
		name string
		path string
	}{
		// Unknown filenames
		{name: "unknown svg", path: "/static/icons/unknown.svg"},
		{name: "favicon name not in allowlist", path: "/static/icons/favicon.svg"},
		{name: "wrong extension png", path: "/static/icons/site.png"},
		{name: "wrong extension ico", path: "/static/icons/site.ico"},
		{name: "empty name trailing slash", path: "/static/icons/"},

		// Missing extension
		{name: "missing extension site", path: "/static/icons/site"},
		{name: "missing extension user", path: "/static/icons/user"},
		{name: "missing extension admin", path: "/static/icons/admin"},
		{name: "missing extension device-laptop", path: "/static/icons/device-laptop"},

		// Case variants (allowlist is strictly case-sensitive lowercase)
		{name: "uppercase extension", path: "/static/icons/site.SVG"},
		{name: "capitalized site", path: "/static/icons/Site.svg"},
		{name: "uppercase admin", path: "/static/icons/ADMIN.svg"},
		{name: "mixed case device-laptop", path: "/static/icons/device-Laptop.svg"},

		// Path traversal attempts (URL-encoded and raw)
		{name: "encoded parent traversal web.go", path: "/static/icons/..%2Fweb.go"},
		{name: "encoded parent traversal static.go", path: "/static/icons/..%2Fstatic.go"},
		{name: "double encoded parent traversal", path: "/static/icons/%2e%2e%2fstatic.go"},
		{name: "encoded multi-level traversal", path: "/static/icons/..%2F..%2F..%2Fgo.mod"},
		{name: "encoded backslash traversal", path: "/static/icons/..%5Cstatic.go"},
		{name: "raw parent traversal static.go", path: "/static/icons/../static.go"},
		{name: "raw multi-level traversal go.mod", path: "/static/icons/../../go.mod"},
		{name: "nested subpath", path: "/static/icons/sub/site.svg"},
		{name: "dot segment prefix", path: "/static/icons/.%2Fsite.svg"},
		{name: "leading whitespace", path: "/static/icons/%20site.svg"},
		{name: "trailing whitespace", path: "/static/icons/site.svg%20"},
		{name: "null byte suffix", path: "/static/icons/site.svg%00"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			env.router.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Errorf("GET %s: status = %d, want %d (body=%q)", tc.path, rec.Code, http.StatusNotFound, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(body, "package handler") || strings.Contains(body, "<svg") {
				t.Errorf("GET %s: response unexpectedly leaked code or SVG content: %q", tc.path, body)
			}
		})
	}
}

func TestStaticIconRoutesRejectNonGetMethods(t *testing.T) {
	env := newTestEnv(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/favicon.svg"},
		{http.MethodPut, "/favicon.svg"},
		{http.MethodDelete, "/favicon.svg"},
		{http.MethodPost, "/static/icons/site.svg"},
		{http.MethodPut, "/static/icons/user.svg"},
		{http.MethodDelete, "/static/icons/admin.svg"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status = %d, want 404 or 405", tc.method, tc.path, rec.Code)
		}
	}
}

func TestStaticIconsConcurrentAccess(t *testing.T) {
	env := newTestEnv(t)

	paths := []string{
		"/favicon.svg",
		"/static/icons/site.svg",
		"/static/icons/user.svg",
		"/static/icons/admin.svg",
		"/static/icons/device-laptop.svg",
		"/static/icons/device-smartphone.svg",
		"/static/icons/device-chip.svg",
		"/static/icons/device-gear.svg",
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := paths[idx%len(paths)]
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			env.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent GET %s: status = %d, want 200", p, rec.Code)
			}
			if rec.Header().Get("Content-Type") != "image/svg+xml; charset=utf-8" {
				t.Errorf("concurrent GET %s: Content-Type = %q", p, rec.Header().Get("Content-Type"))
			}
		}(i)
	}
	wg.Wait()
}
