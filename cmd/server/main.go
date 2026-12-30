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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"resource-manager/internal/auth"
	"resource-manager/internal/config"
	"resource-manager/internal/handler"
	"resource-manager/internal/store"
)

const (
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 5 * time.Second
)

func main() {
	configFlag := flag.String("config", "", "path to TOML configuration file (overrides RM_CONFIG and ./config.toml)")
	flag.Parse()

	cfgPath := config.ResolvePath(*configFlag)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err = run(ctx, cfg, func(addr string) {
		log.Printf("Resource Manager listening on %s (db=%s)", addr, cfg.DBPath)
	})
	if err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func run(ctx context.Context, cfg config.Config, onListen func(addr string)) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate config: %w", err)
	}

	tm, err := auth.NewTokenManager(cfg.Auth)
	if err != nil {
		return fmt.Errorf("init token manager: %w", err)
	}

	s, err := store.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		_ = s.Close()
		return fmt.Errorf("listen %q: %w", cfg.ListenAddr, err)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler.NewRouter(s, tm),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	if onListen != nil {
		onListen(ln.Addr().String())
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		closeErr := s.Close()
		if serveErr != nil {
			return fmt.Errorf("serve http: %w", serveErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close store: %w", closeErr)
		}
		return nil

	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		shutdownErr := srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		closeErr := s.Close()

		if shutdownErr != nil {
			return fmt.Errorf("shutdown http server: %w", shutdownErr)
		}
		if serveErr != nil {
			return fmt.Errorf("serve http: %w", serveErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close store: %w", closeErr)
		}
		return nil
	}
}
