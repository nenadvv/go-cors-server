package proxy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nenadv/go-cors-server/config"
)

// Handler is an http.Handler that validates origins, enforces rate limits,
// and reverse-proxies requests to the target URL embedded in the request path.
//
// Request format:
//
//	GET /<scheme>://<host>/<path>
//	e.g. GET /https://api.example.com/v1/data
type Handler struct {
	cfg          *config.Config
	originSet    map[string]struct{}
	requiredHdrs []string
	removeHdrs   []string
	mu           sync.Mutex
	rateBuckets  map[string]*bucket
}

// bucket tracks per-origin request counts for a sliding 1-minute window.
type bucket struct {
	count   int
	resetAt time.Time
}

// New creates a Handler from the provided config.
func New(cfg *config.Config) *Handler {
	originSet := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		originSet[strings.ToLower(strings.TrimRight(o, "/"))] = struct{}{}
	}

	return &Handler{
		cfg:          cfg,
		originSet:    originSet,
		requiredHdrs: cfg.RequiredHeaders,
		removeHdrs:   cfg.RemoveHeaders,
		rateBuckets:  make(map[string]*bucket),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// --- Health check ---
	if r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		return
	}

	// --- IP whitelist ---
	if len(h.cfg.AllowedIPs) > 0 {
		clientIP := realIP(r)
		if !h.ipAllowed(clientIP) {
			h.errorf(w, http.StatusForbidden,
				"IP address not allowed: %s", clientIP)
			return
		}
	}

	// --- API Key authentication ---
	if h.cfg.APIKey != "" {
		providedKey := r.Header.Get("X-Api-Key")
		if providedKey != h.cfg.APIKey {
			h.errorf(w, http.StatusUnauthorized,
				"invalid or missing API key")
			return
		}
	}

	origin := r.Header.Get("Origin")

	// --- Required headers ---
	for _, required := range h.requiredHdrs {
		if r.Header.Get(required) == "" {
			h.errorf(w, http.StatusForbidden,
				"missing required header: %s", required)
			return
		}
	}

	// --- Origin whitelist ---
	if !h.originAllowed(origin) {
		h.errorf(w, http.StatusForbidden,
			"origin not allowed: %s", origin)
		return
	}

	// --- Rate limiting ---
	if h.cfg.RateLimitPerMin > 0 && !h.allow(origin) {
		h.errorf(w, http.StatusTooManyRequests,
			"rate limit exceeded for origin: %s", origin)
		return
	}

	// --- Parse target URL from path ---
	// Path starts with "/" followed by the full target URL, e.g. /https://api.example.com/foo
	rawTarget := strings.TrimPrefix(r.URL.Path, "/")
	if r.URL.RawQuery != "" {
		rawTarget += "?" + r.URL.RawQuery
	}

	targetURL, err := url.Parse(rawTarget)
	if err != nil || targetURL.Host == "" {
		h.errorf(w, http.StatusBadRequest,
			"invalid or missing target URL; usage: /<scheme>://<host>/<path>")
		return
	}

	// --- Handle OPTIONS preflight ---
	if r.Method == http.MethodOptions {
		setCORSHeaders(w.Header(), origin)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// --- Build and execute reverse proxy ---
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL = targetURL
			req.Host = targetURL.Host

			// Remove headers that must not be forwarded.
			for _, hdr := range h.removeHdrs {
				req.Header.Del(hdr)
			}

			// Propagate real client IP.
			if clientIP := realIP(r); clientIP != "" {
				req.Header.Set("X-Forwarded-For", clientIP)
			}

			// Ensure the request doesn't carry proxy-specific headers downstream.
			req.Header.Del("X-Cors-Proxy")
		},
		ModifyResponse: func(resp *http.Response) error {
			setCORSHeaders(resp.Header, origin)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			slog.Error("proxy error", "target", targetURL.String(), "err", proxyErr)
			h.errorf(rw, http.StatusBadGateway, "upstream error: %s", proxyErr.Error())
		},
	}

	proxy.ServeHTTP(w, r)

	slog.Info("proxied",
		"method", r.Method,
		"origin", origin,
		"target", targetURL.String(),
		"latency", time.Since(start).String(),
	)
}

// setCORSHeaders sets CORS response headers on an http.Header map.
func setCORSHeaders(hdr http.Header, origin string) {
	hdr.Set("Access-Control-Allow-Origin", origin)
	hdr.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	hdr.Set("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, Authorization, X-Api-Key")
	hdr.Set("Access-Control-Allow-Credentials", "true")
	hdr.Set("Access-Control-Max-Age", "86400")
	hdr.Set("Vary", "Origin")
}

func (h *Handler) originAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	key := strings.ToLower(strings.TrimRight(origin, "/"))
	_, ok := h.originSet[key]
	return ok
}

func (h *Handler) allow(origin string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()
	b, exists := h.rateBuckets[origin]
	if !exists || now.After(b.resetAt) {
		h.rateBuckets[origin] = &bucket{count: 1, resetAt: now.Add(time.Minute)}
		return true
	}
	b.count++
	return b.count <= h.cfg.RateLimitPerMin
}

func (h *Handler) errorf(w http.ResponseWriter, code int, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	slog.Warn("request rejected", "status", code, "reason", msg)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *Handler) ipAllowed(ip string) bool {
	if len(h.cfg.AllowedIPs) == 0 {
		return true // No IP restrictions configured
	}

	for _, allowedIP := range h.cfg.AllowedIPs {
		// Simple exact match (could be enhanced with CIDR support if needed)
		if ip == allowedIP {
			return true
		}
		// Support for basic prefix matching (e.g., "192.168.1.")
		if strings.HasSuffix(allowedIP, ".") && strings.HasPrefix(ip, allowedIP) {
			return true
		}
	}
	return false
}

func realIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		// Take only the first address from a potentially comma-separated list.
		return strings.TrimSpace(strings.SplitN(ip, ",", 2)[0])
	}
	// Strip port from RemoteAddr.
	addr := r.RemoteAddr
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}
