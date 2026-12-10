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
	"github.com/ashutosh/project-go/internal/db"
	"github.com/ashutosh/project-go/internal/handlers"
	"github.com/ashutosh/project-go/internal/mcp"
)

func main() {
	cfg, mcpCfg := config.MustLoadConfig()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	_, err := db.Connect(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("db.Connect: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mcpSrv, err := mcp.New(ctx, mcpCfg, logger)
	if err != nil {
		log.Fatalf("mcp server: %v", err)
	}
	defer mcpSrv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handlers.Healthz)

	server := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      mux,
		ReadTimeout:  time.Second * 10,
		WriteTimeout: time.Second * 10,
		IdleTimeout:  time.Second * 20,
	}

	log.Printf("Server started on http://localhost:%v", cfg.Port)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server did not start, error: %v", err)
	}
}
