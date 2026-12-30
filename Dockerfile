# syntax=docker/dockerfile:1

FROM golang:1.24.4-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/resource-manager ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 1000 -S app \
    && adduser -u 1000 -S -G app app \
    && mkdir -p /data /etc/resource-manager \
    && chown -R app:app /data /etc/resource-manager

COPY --from=builder /out/resource-manager /usr/local/bin/resource-manager

ENV RM_CONFIG=/etc/resource-manager/config.toml

USER app
WORKDIR /data

EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/resource-manager"]
