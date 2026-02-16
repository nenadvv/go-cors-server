# ── Build stage ──────────────────────────────────────────────────────────────
FROM golang:1.23-alpine AS builder

WORKDIR /app

# Cache dependency downloads separately from source changes.
COPY go.mod ./
RUN go mod download

COPY . .

# Build a static binary (no CGO, no libc dependency).
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o cors-server .

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM scratch

# Copy only the binary — results in a ~7 MB image.
COPY --from=builder /app/cors-server /cors-server

# Copy TLS CA certificates so the proxy can reach HTTPS upstreams.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

EXPOSE 3000

ENV HOST=0.0.0.0
ENV PORT=3000

ENTRYPOINT ["/cors-server"]
