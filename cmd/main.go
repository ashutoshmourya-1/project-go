package main

import (
	"log"
	"net/http"
	"time"

	"github.com/ashutosh/project-go/internal/config"
)

func main() {
	cfg := config.MustLoadConfig()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok"}`))
	})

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
