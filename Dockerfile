# syntax=docker/dockerfile:1
# Simple Resource Manager
# Copyright (C) 2026  Andrej Zacharevicz
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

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
