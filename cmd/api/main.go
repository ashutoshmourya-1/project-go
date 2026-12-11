package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ashutosh/project-go/internal/config"
	"github.com/ashutosh/project-go/internal/mcp-server"
)

func main() {
	cfg, mcpCfg := config.MustLoadConfig()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mcpSrv, err := mcp_server.New(ctx, mcpCfg, logger)
	if err != nil {
		log.Fatalf("mcp server: %v", err)
	}
	defer mcpSrv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/mcp", mcpSrv.Handler())

	server := &http.Server{
		Addr:        ":" + cfg.Port,
		Handler:     mux,
		ReadTimeout: time.Second * 10,
		IdleTimeout: time.Second * 20,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdownCtx)
	}()

	log.Printf("Server started on http://localhost:%v", cfg.Port)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server did not start, error: %v", err)
	}
}
