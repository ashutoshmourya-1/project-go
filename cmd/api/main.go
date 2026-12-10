package main

import (
	"log"
	"net/http"
	"time"

	"github.com/ashutosh/project-go/internal/config"
	"github.com/ashutosh/project-go/internal/db"
	"github.com/ashutosh/project-go/internal/handlers"
)

func main() {
	cfg := config.MustLoadConfig()

	_, err := db.Connect(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("db.Connect: %v", err)
	}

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
