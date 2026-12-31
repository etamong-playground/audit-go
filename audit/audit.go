// Package audit implements the etamong-lab cross-app logging convention:
// one request id (`ref`) joins one access line, zero-or-more audit lines, and any
// httperr error line — across services, on the same Grafana dashboards.
//
// Component coverage for the LLM Prompt Handling Standard:
//
//   - 1 access + audit log lines: AccessLogMiddleware, Line
//   - 2 anonymized prompt storage: AnonID, MaskPII, embedded migration
//   - 4 (partial) prompt audit metric helpers
//
// Request-id correlation: audit-go reads the correlation id set by
// httpx.RequestID (from httpx-go). Install httpx.RequestID as the outermost
// middleware; AccessLogMiddleware and ReqID will read the same id automatically.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	httpx "github.com/etamong-playground/httpx-go"
)

// Config tunes app-wide identity for log records.
type Config struct {
	// App tags every audit line so a single Grafana query separates services.
	App string
	// Salt keys AnonID. If empty, falls back to DATABASE_URL, then to a process-
	// lifetime random key (logged once). Set explicitly in prod for stable hashes
	// across replica restarts.
	Salt string
	// Output is the writer for both access and audit JSON lines. Defaults to
	// os.Stdout, which Promtail tails into Loki.
	Output io.Writer
	// TrustForwardAuth opts into reading X-Forwarded-* identity headers as the
	// default access-log user. Leave false for apps using native in-app OIDC so
	// client-supplied forwarded headers cannot spoof access-log attribution.
	TrustForwardAuth bool
}

var (
	cfg     Config
	cfgOnce sync.Once
	logger  *slog.Logger
)

// Init configures the package once. Subsequent calls are no-ops; tests may use
// reset internally. Safe to call zero times — defaults apply lazily.
func Init(c Config) {
	cfgOnce.Do(func() {
		if c.Output == nil {
			c.Output = os.Stdout
		}
		if c.Salt == "" {
			c.Salt = os.Getenv("DATABASE_URL")
		}
		if c.Salt == "" {
			var b [32]byte
			_, _ = rand.Read(b[:])
			c.Salt = hex.EncodeToString(b[:])
			log.Printf("audit: no Salt or DATABASE_URL — using a process-lifetime random key (hashes won't be stable across restarts)")
		}
		cfg = c
		logger = slog.New(slog.NewJSONHandler(cfg.Output, &slog.HandlerOptions{
			ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if a.Key == slog.LevelKey {
					if lv, ok := a.Value.Any().(slog.Level); ok {
						a.Value = slog.StringValue(strings.ToLower(lv.String()))
					}
				}
				return a
			},
		}))
	})
}

func ensureInit() {
	if logger == nil {
		Init(Config{})
	}
}

// NewRef returns a fresh 8-hex correlation id, the standard etamong-lab ref shape.
// Delegates to httpx.NewRef — single source of the ref format.
func NewRef() string {
	return httpx.NewRef()
}

// ReqID returns the request-scoped correlation id set by httpx.RequestID, or ""
// if that middleware was not installed for this request. audit-go shares httpx-go's
// context key so a single outermost httpx.RequestID populates the ref for access
// lines, audit lines, and error lines alike.
func ReqID(ctx context.Context) string {
	return httpx.ReqID(ctx)
}

// RequestIDMiddleware is a thin compatibility shim around httpx.RequestID.
// New code should install httpx.RequestID directly; this wrapper exists so apps
// that already import audit.RequestIDMiddleware continue to work and automatically
// populate httpx's context key.
//
// Deprecated: use httpx.RequestID from github.com/etamong-playground/httpx-go instead.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return httpx.RequestID(next)
}

type accessLine struct {
	Time     string `json:"time"`
	Kind     string `json:"kind"`
	Ref      string `json:"ref,omitempty"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Status   int    `json:"status"`
	Duration int64  `json:"duration_ms"`
	IP       string `json:"ip"`
	User     string `json:"user,omitempty"`
}

type statusCapture struct {
	http.ResponseWriter
	status int
}

func (w *statusCapture) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// AccessLogMiddleware writes one `kind:"access"` JSON line per request. Skips
// `/healthz` to keep Loki clean. Uses route template (`r.Pattern` on Go 1.22+)
// when available to keep cardinality finite.
func AccessLogMiddleware(next http.Handler) http.Handler {
	return AccessLogMiddlewareWithOptions(next, AccessLogOptions{})
}

// AccessLogOptions selects access-log values without changing the request passed to handlers.
// Nil callbacks retain the default behavior; an empty callback result stays empty.
// Callbacks must be safe for concurrent requests and return values suitable for retention.
// Request correlation is controlled separately by the installed request-ID middleware.
type AccessLogOptions struct {
	Route    func(*http.Request) string
	ClientIP func(*http.Request) string
	User     func(*http.Request) string
}

// AccessLogMiddlewareWithOptions applies per-instance field selection and skips /healthz.
// Route runs after the handler so it can use the selected route template.
func AccessLogMiddlewareWithOptions(next http.Handler, options AccessLogOptions) http.Handler {
	ensureInit()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		sc := &statusCapture{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sc, r)
		path := r.URL.Path
		if r.Pattern != "" {
			path = r.Pattern
		}
		if options.Route != nil {
			path = options.Route(r)
		}
		ip := ClientIP(r)
		user := ""
		if cfg.TrustForwardAuth {
			user = AuthUser(r)
		}
		if options.ClientIP != nil {
			ip = options.ClientIP(r)
		}
		if options.User != nil {
			user = options.User(r)
		}
		line := accessLine{
			Time:     start.UTC().Format(time.RFC3339),
			Kind:     "access",
			Ref:      ReqID(r.Context()),
			Method:   r.Method,
			Path:     path,
			Status:   sc.status,
			Duration: time.Since(start).Milliseconds(),
			IP:       ip,
			User:     user,
		}
		b, err := json.Marshal(line)
		if err != nil {
			log.Printf("audit: access marshal error: %v", err)
			return
		}
		fmt.Fprintln(cfg.Output, string(b))
	})
}

// Line emits one planning#193 audit record. result is "ok" | "denied" | "error".
// detail carries app-specific fields and is logged verbatim — mask any PII
// before passing it in.
func Line(ref, actor, action, target, result string, detail map[string]any) {
	ensureInit()
	logger.LogAttrs(context.Background(), slog.LevelInfo, "audit",
		slog.String("app", cfg.App),
		slog.String("ref", ref),
		slog.String("actor", actor),
		slog.String("action", action),
		slog.String("target", target),
		slog.String("result", result),
		slog.Any("detail", detail),
	)
}

func isTrustedProxyIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// ClientIP returns the client IP from X-Forwarded-For scanned right-to-left:
// it skips invalid entries and trusted proxy hops (loopback, RFC1918/ULA,
// link-local) so client-prepended entries cannot spoof the address, falling
// back to the rightmost valid XFF entry, then X-Real-Ip, then RemoteAddr.
func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		rightmostValid := ""
		for i := len(parts) - 1; i >= 0; i-- {
			tok := strings.TrimSpace(parts[i])
			parsed := net.ParseIP(tok)
			if parsed == nil {
				continue
			}
			if rightmostValid == "" {
				rightmostValid = tok
			}
			if !isTrustedProxyIP(parsed) {
				return tok
			}
		}
		if rightmostValid != "" {
			return rightmostValid
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-Ip")); xri != "" {
		if net.ParseIP(xri) != nil {
			return xri
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// AuthUser reads the identity our forward-auth (oauth2-proxy / Authentik) sets:
// preferred username first, then user, then email.
func AuthUser(r *http.Request) string {
	if u := r.Header.Get("X-Forwarded-Preferred-Username"); u != "" {
		return u
	}
	if u := r.Header.Get("X-Forwarded-User"); u != "" {
		return u
	}
	return r.Header.Get("X-Forwarded-Email")
}

// AnonID returns a keyed, truncated HMAC-SHA256 of an actor identifier so abuse
// can be correlated per-actor without persisting the raw value.
func AnonID(value string) string {
	if value == "" {
		return ""
	}
	ensureInit()
	mac := hmac.New(sha256.New, []byte(cfg.Salt))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}
