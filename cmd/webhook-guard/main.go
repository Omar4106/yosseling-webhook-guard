package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
	"webhook-guard/internal/guard"
)

func run() error {
	key, err := base64.RawURLEncoding.DecodeString(os.Getenv("WEBHOOK_SECRET"))
	if err != nil {
		return errors.New("WEBHOOK_SECRET must be unpadded base64url")
	}
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	g, err := guard.New(guard.Config{Key: key, Logger: logger})
	if err != nil {
		return err
	}
	port := os.Getenv("WEBHOOK_PORT")
	if port == "" {
		port = "8088"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 {
		return errors.New("WEBHOOK_PORT must be 1024–65535")
	}
	// No bind-address override; the service is intentionally local-only.
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(n))
	server := &http.Server{Addr: address, Handler: g.Handler(), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: log.New(os.Stderr, "http-server ", log.LstdFlags|log.LUTC)}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return errors.New("unable to bind local port")
	}
	logger.Printf("listening on http://%s (local-only)", address)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	select {
	case err = <-result:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("server stopped unexpectedly")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = server.Shutdown(shutdown); err != nil {
			return errors.New("graceful shutdown timed out")
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
