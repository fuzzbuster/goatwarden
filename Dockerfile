# syntax=docker/dockerfile:1

# Stage 1: Build a minimal static goatwarden binary (CGO_ENABLED=0).
FROM golang:1.27-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X github.com/goatwarden/goatwarden/internal/version.Version=${VERSION} -X github.com/goatwarden/goatwarden/internal/version.Commit=${COMMIT} -X github.com/goatwarden/goatwarden/internal/version.Date=${BUILD_DATE}" \
    -o /out/goatwarden ./cmd/goatwarden

# Stage 2: Minimal non-root runtime image with persisted SQLite storage volume.
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 goatwarden \
    && adduser -S -D -H -u 10001 -G goatwarden goatwarden \
    && mkdir -p /data /etc/goatwarden \
    && chown -R goatwarden:goatwarden /data /etc/goatwarden

COPY --from=builder --chown=goatwarden:goatwarden /out/goatwarden /usr/local/bin/goatwarden

USER goatwarden:goatwarden
WORKDIR /data

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/goatwarden"]
CMD ["server", "--config", "/etc/goatwarden/goatwarden.yaml"]
