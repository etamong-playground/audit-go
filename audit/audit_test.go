package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func resetForTest(out *bytes.Buffer) {
	cfgOnce = sync.Once{}
	logger = nil
	cfg = Config{}
	Init(Config{App: "testapp", Salt: "test-salt", Output: out})
}

func TestRequestIDMiddleware_Mints(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)

	var got string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = ReqID(r.Context())
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	h.ServeHTTP(rec, req)

	if len(got) != 8 {
		t.Fatalf("minted ref %q is not 8 hex", got)
	}
	if echo := rec.Header().Get("X-Request-Id"); echo != got {
		t.Fatalf("X-Request-Id %q != ctx %q", echo, got)
	}
}

func TestRequestIDMiddleware_PassesThrough(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)

	var got string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = ReqID(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("X-Request-Id", "abcdef12")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if got != "abcdef12" {
		t.Fatalf("inbound ref dropped: got %q", got)
	}
}

func TestReqID_NoMiddleware(t *testing.T) {
	if got := ReqID(context.Background()); got != "" {
		t.Fatalf("ReqID without middleware = %q, want empty", got)
	}
}

func TestAnonID_Stable(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)
	a := AnonID("to.jooholee@gmail.com")
	b := AnonID("to.jooholee@gmail.com")
	if a != b {
		t.Fatalf("AnonID not stable: %s vs %s", a, b)
	}
	if len(a) != 16 {
		t.Fatalf("AnonID len %d, want 16", len(a))
	}
	if AnonID("") != "" {
		t.Fatal("AnonID empty input should return empty")
	}
}

func TestMaskPII(t *testing.T) {
	cases := []struct {
		in, must string
	}{
		{"contact me at to.jooholee@gmail.com please", "[redacted]"},
		{"call 010-1234-5678", "[redacted]"},
		{"rrn 900101-1234567 ok?", "[redacted]"},
		{"my key is sk-abcdef0123456789xyz", "[redacted]"},
		{"Authorization: Bearer eyJ0eXAiOiJKV1QiLCJhbGciOi", "[redacted]"},
		// bare JWT, no Bearer prefix
		{"cookie: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "[redacted]"},
		// vendor token prefixes
		{"key is ghp_16C7e42F292c6912E7710c838347Ae178B4a", "[redacted]"},
		{"key is gho_16C7e42F292c6912E7710c838347Ae178B4a", "[redacted]"},
		{"key is github_pat_11AAAAAAA0aaaaaaaaaaaaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "[redacted]"},
		{"aws key AKIAIOSFODNN7EXAMPLE in use", "[redacted]"},
		{"aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "[redacted]"},
		{"Authorization: Basic dXNlcjpwYXNzd29yZA==", "[redacted]"},
		{"Authorization=Basic dXNlcjpwYXNzd29yZA==", "[redacted]"},
		{"slack token xoxb-fakefakefakefakefakefake here", "[redacted]"},
		{"gitlab token glpat-fakefakefakefakefake here", "[redacted]"},
		{"stripe key sk_live_fakefakefakefakefake here", "[redacted]"},
		{"npm token npm_fakefakefakefakefakefakefakefake here", "[redacted]"},
		{"google key AIzaFake0Fake0Fake0Fake0Fake0Fake0Fake0 here", "[redacted]"},
		// bare 2-segment JWT (no signature at all)
		{"raw jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 no sig", "[redacted]"},
		// unsigned (alg=none) JWT with an empty trailing signature segment
		{"unsigned eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0. done", "[redacted]"},
		// generic secret assignments
		{"password=hunter2", "[redacted]"},
		{"api_key: abc123XYZ", "[redacted]"},
		{`secret="topSecretValue"`, "[redacted]"},
		{"passwd:hunter2222", "[redacted]"},
		// JSON-shape assignments — closing quote sits between key and separator
		{`{"password":"hunter2secret"}`, "[redacted]"},
		{`{"aws_secret_access_key":"wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY"}`, "[redacted]"},
		{`"token":"eyJfoo"`, "[redacted]"},
		// Luhn-valid credit card, grouped and ungrouped
		{"card 4111 1111 1111 1111 expires soon", "[redacted]"},
		{"card 4111-1111-1111-1111 expires soon", "[redacted]"},
	}
	for _, c := range cases {
		got := MaskPII(c.in)
		if !strings.Contains(got, c.must) {
			t.Errorf("MaskPII(%q) = %q, missing %q", c.in, got, c.must)
		}
	}
}

// TestMaskPII_NotMasked covers near-misses that must survive untouched —
// masking these would shred ordinary prose/short IDs, which the fleet
// fail-safe posture (over-mask over leak) doesn't require.
func TestMaskPII_NotMasked(t *testing.T) {
	cases := []string{
		"please renew your token soon",
		"we need a basic understanding of the algorithm",
		"this is topsecretvalue embedded in a word",
		"ghp_tooshort",
		"AKIAABCDEFGHIJKLM", // 13 chars after prefix, not 16
		"xoxb-short",
		"glpat-tooshort",
		"sk_live_tooshort",
		"npm_tooshort",
		"AIzaTooShortNotThirtyFiveCharsLong",
		"room 42",
		"order id 12345",
		"see the api documentation",
		"request_token_count: 5", // "token" isn't a standalone word here (no \b before it)
	}
	for _, in := range cases {
		if got := MaskPII(in); got != in {
			t.Errorf("MaskPII(%q) = %q, want unchanged", in, got)
		}
	}
}

// TestMaskPII_Idempotent asserts re-running MaskPII on already-masked text
// is a no-op — required since AccessLog/audit callers may double-wrap output
// from an upstream service that already masked its own logs.
func TestMaskPII_Idempotent(t *testing.T) {
	inputs := []string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig",
		"ghp_16C7e42F292c6912E7710c838347Ae178B4a",
		"password=hunter2",
		"Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"Authorization=Basic dXNlcjpwYXNzd29yZA==",
		"card 4111 1111 1111 1111",
		`{"password":"hunter2secret"}`,
		`{"aws_secret_access_key":"wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY"}`,
		`"token":"eyJfoo"`,
		"raw jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 no sig",
		"unsigned eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0. done",
	}
	for _, in := range inputs {
		once := MaskPII(in)
		twice := MaskPII(once)
		if once != twice {
			t.Errorf("MaskPII not idempotent for %q: once=%q twice=%q", in, once, twice)
		}
	}
}

// TestLuhnValid pins the checksum used to gate credit-card masking so
// arbitrary same-length digit runs (invoice/order/tracking numbers) aren't
// treated as card numbers.
func TestLuhnValid(t *testing.T) {
	cases := []struct {
		digits string
		want   bool
	}{
		{"4111111111111111", true},  // well-known Visa test PAN
		{"4111111111111112", false}, // tampered last digit
		{"4532015112830366", true},  // valid test PAN
		{"1234567890123", false},    // arbitrary 13-digit run, not a card
	}
	for _, c := range cases {
		if got := luhnValid(c.digits); got != c.want {
			t.Errorf("luhnValid(%q) = %v, want %v", c.digits, got, c.want)
		}
	}
}

func TestAccessLog_Emit(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)

	h := RequestIDMiddleware(AccessLogMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/x", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.1, 10.0.0.1")
	req.Header.Set("X-Forwarded-Email", "spoofed@example.com")
	h.ServeHTTP(httptest.NewRecorder(), req)

	line := buf.String()
	if !strings.Contains(line, `"kind":"access"`) {
		t.Fatalf("no access kind: %s", line)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &rec); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, line)
	}
	if rec["status"].(float64) != float64(http.StatusTeapot) {
		t.Errorf("status=%v", rec["status"])
	}
	if rec["ip"] != "203.0.113.1" {
		t.Errorf("ip=%v want 203.0.113.1", rec["ip"])
	}
	if u, ok := rec["user"]; ok && u != "" {
		t.Errorf("user=%v want empty when TrustForwardAuth is false", u)
	}
	if ref, _ := rec["ref"].(string); len(ref) != 8 {
		t.Errorf("ref=%v, want 8-hex", rec["ref"])
	}
}

func TestAccessLog_TrustForwardAuthAndExplicitUser(t *testing.T) {
	t.Run("config TrustForwardAuth=true", func(t *testing.T) {
		var buf bytes.Buffer
		cfgOnce = sync.Once{}
		logger = nil
		cfg = Config{}
		Init(Config{App: "testapp", Salt: "test-salt", Output: &buf, TrustForwardAuth: true})

		h := RequestIDMiddleware(AccessLogMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
		req.Header.Set("X-Forwarded-Email", "to.jooholee@gmail.com")
		h.ServeHTTP(httptest.NewRecorder(), req)

		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		if rec["user"] != "to.jooholee@gmail.com" {
			t.Errorf("user=%v want to.jooholee@gmail.com", rec["user"])
		}
	})

	t.Run("explicit User callback overrides default", func(t *testing.T) {
		var buf bytes.Buffer
		resetForTest(&buf)

		h := RequestIDMiddleware(AccessLogMiddlewareWithOptions(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}),
			AccessLogOptions{User: AuthUser},
		))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
		req.Header.Set("X-Forwarded-Email", "proxy@example.com")
		h.ServeHTTP(httptest.NewRecorder(), req)

		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		if rec["user"] != "proxy@example.com" {
			t.Errorf("user=%v want proxy@example.com", rec["user"])
		}
	})
}

func TestClientIP_AntiSpoof(t *testing.T) {
	cases := []struct {
		name       string
		xff        string
		xri        string
		remoteAddr string
		want       string
	}{
		{
			name:       "spoofed left IP and internal right proxy hop",
			xff:        "198.51.100.99, 203.0.113.1, 10.0.0.1",
			remoteAddr: "10.244.0.5:1234",
			want:       "203.0.113.1",
		},
		{
			name:       "skips invalid tokens from right",
			xff:        "not-an-ip, 203.0.113.1",
			remoteAddr: "10.244.0.5:1234",
			want:       "203.0.113.1",
		},
		{
			name:       "all-internal returns rightmost valid",
			xff:        "10.119.0.50, 10.244.1.8",
			remoteAddr: "10.244.0.5:1234",
			want:       "10.244.1.8",
		},
		{
			name:       "invalid X-Real-Ip falls back to IPv6 RemoteAddr host",
			xri:        "garbage",
			remoteAddr: "[2001:db8::1]:8443",
			want:       "2001:db8::1",
		},
		{
			name:       "valid X-Real-Ip used when XFF absent",
			xri:        "203.0.113.9",
			remoteAddr: "10.244.0.5:1234",
			want:       "203.0.113.9",
		},
		{
			name:       "multiple invalid XFF tokens fall back to X-Real-Ip",
			xff:        "foo, bar",
			xri:        "203.0.113.10",
			remoteAddr: "10.244.0.5:1234",
			want:       "203.0.113.10",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				req.Header.Set("X-Real-Ip", tc.xri)
			}
			if got := ClientIP(req); got != tc.want {
				t.Errorf("ClientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAccessLog_SkipsHealthz(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)
	h := AccessLogMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if buf.Len() != 0 {
		t.Fatalf("healthz logged: %s", buf.String())
	}
}

func TestAuditLine(t *testing.T) {
	var buf bytes.Buffer
	resetForTest(&buf)
	Line("abcdef12", "to.jooholee@gmail.com", "prompt.generate", "diagram", "ok",
		map[string]any{"llm_model": "qwen3:4b", "duration_ms": 812})

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	if rec["msg"] != "audit" {
		t.Errorf("msg=%v", rec["msg"])
	}
	if rec["app"] != "testapp" {
		t.Errorf("app=%v", rec["app"])
	}
	if rec["ref"] != "abcdef12" {
		t.Errorf("ref=%v", rec["ref"])
	}
	if rec["level"] != "info" {
		t.Errorf("level=%v (want lowercased)", rec["level"])
	}
}

func TestMigrationsEmbedded(t *testing.T) {
	b, err := Migrations.ReadFile("migrations/0001_prompt_audit.sql")
	if err != nil {
		t.Fatalf("embed read: %v", err)
	}
	if !bytes.Contains(b, []byte("prompt_audit")) || !bytes.Contains(b, []byte("system_prompts")) {
		t.Fatal("migration missing expected tables")
	}
}
