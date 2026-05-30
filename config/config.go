package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds all server configuration.
type Config struct {
	Host            string
	Port            string
	AllowedOrigins  []string
	RequiredHeaders []string
	RemoveHeaders   []string
	RateLimitPerMin int
	APIKey          string
	AllowedIPs      []string
}

// Load builds a Config from environment variables and an optional origins file.
//
// Origin loading priority (first match wins):
//  1. ORIGINS_FILE env var  — path to a text file, one origin per line
//  2. origins.txt           — looked up in the working directory automatically
//  3. ALLOWED_ORIGINS env   — comma-separated fallback
//
// Other environment variables:
//
//	HOST        - bind address (default: 0.0.0.0)
//	PORT        - bind port (default: 3000)
//	RATE_LIMIT  - max requests per origin per minute (default: 60, 0 = disabled)
//	API_KEY     - required API key for authentication (optional but recommended)
//	ALLOWED_IPS - comma-separated list of allowed IP addresses/CIDR ranges (optional)
func Load() *Config {
	host := envOr("HOST", "0.0.0.0")
	port := envOr("PORT", "3000")

	origins, err := loadOrigins()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not load origins: %v\n", err)
	}

	rateLimit := 60
	if raw := os.Getenv("RATE_LIMIT"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			rateLimit = v
		}
	}

	apiKey := os.Getenv("API_KEY")

	var allowedIPs []string
	if raw := os.Getenv("ALLOWED_IPS"); raw != "" {
		allowedIPs = splitTrim(raw, ",")
	}

	return &Config{
		Host:            host,
		Port:            port,
		AllowedOrigins:  origins,
		RequiredHeaders: []string{"origin", "x-requested-with"},
		RemoveHeaders:   []string{"cookie", "cookie2", "authorization"},
		RateLimitPerMin: rateLimit,
		APIKey:          apiKey,
		AllowedIPs:      allowedIPs,
	}
}

// loadOrigins resolves the allowed origins using the priority described in Load.
func loadOrigins() ([]string, error) {
	// 1. Explicit file path via env var.
	if path := os.Getenv("ORIGINS_FILE"); path != "" {
		return readOriginsFile(path)
	}

	// 2. Auto-discover origins.txt in the working directory.
	if _, err := os.Stat("origins.txt"); err == nil {
		return readOriginsFile("origins.txt")
	}

	// 3. Comma-separated env var fallback.
	if raw := os.Getenv("ALLOWED_ORIGINS"); raw != "" {
		return splitTrim(raw, ","), nil
	}

	return nil, fmt.Errorf("no origins source found: create origins.txt, set ORIGINS_FILE, or set ALLOWED_ORIGINS")
}

// readOriginsFile reads a text file and returns non-empty, non-comment lines.
// Lines starting with '#' are treated as comments and ignored.
func readOriginsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	var origins []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		origins = append(origins, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	return origins, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func splitTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
