package api

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"zlmk-tunnel/internal/config"
	"zlmk-tunnel/internal/health"
)

// StartReadOnlyServer exposes a strictly read-only, Bearer-authenticated JSON API
// for Telegram bots and monitoring dashboards (/api/status, /api/health).
func StartReadOnlyServer(cfg *config.Config, stats *health.Stats, probe func() error) {
	if cfg.APIListen == "" {
		return
	}
	mux := http.NewServeMux()

	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if cfg.APIToken != "" {
				got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.APIToken)) != 1 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/api/health", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"version":   config.Version,
			"mode":      cfg.Mode,
			"direction": cfg.Direction,
			"transport": cfg.Transport,
		})
	}))

	mux.HandleFunc("/api/status", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":   config.Version,
			"mode":      cfg.Mode,
			"direction": cfg.Direction,
			"transport": cfg.Transport,
			"stats":     stats.Snapshot(),
		})
	}))

	if probe != nil && cfg.APIToken != "" {
		mux.HandleFunc("/api/test", auth(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			if err := probe(); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"round_trip_ms": time.Since(start).Milliseconds()})
		}))
	}
	srv := &http.Server{
		Addr:              cfg.APIListen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("api: read-only telemetry listening on http://%s", cfg.APIListen)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("api: server error: %v", err)
		}
	}()
}
