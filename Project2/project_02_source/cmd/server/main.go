package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"secnote/internal/crypto"
	"secnote/internal/server"
	"secnote/internal/store"
)

// serverSecretsFile persists auto-generated server secrets (Pepper, JWT key, URL HMAC key)
// with 0600 permissions so tokens and password hashes survive server restarts cleanly.
type serverSecrets struct {
	PepperHex    string
	JWTSecretHex string
	URLSecretHex string
}

func loadOrInitSecret(envName, filePath string, byteLen int) ([]byte, error) {
	if v := os.Getenv(envName); v != "" {
		b, err := hex.DecodeString(v)
		if err == nil && len(b) >= byteLen {
			return b, nil
		}
		if len(v) >= byteLen {
			return []byte(v), nil
		}
		return nil, fmt.Errorf("%s must be at least %d bytes (or hex)", envName, byteLen)
	}
	if data, err := os.ReadFile(filePath); err == nil {
		b, err := hex.DecodeString(string(data))
		if err == nil && len(b) >= byteLen {
			return b, nil
		}
	}
	b, err := crypto.RandomBytes(byteLen)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filePath, []byte(hex.EncodeToString(b)), 0600); err != nil {
		return nil, err
	}
	return b, nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address (host:port)")
	dataDir := flag.String("data-dir", "./server_data", "Directory for SQLite database and server secret keys")
	jwtTTL := flag.Duration("jwt-ttl", 2*time.Hour, "JWT session lifetime")
	reapInterval := flag.Duration("cleanup-interval", 15*time.Second, "Background expired share cleanup interval")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		log.Fatalf("failed to create data directory: %v", err)
	}

	pepper, err := loadOrInitSecret("SECNOTE_PEPPER", filepath.Join(*dataDir, "pepper.key"), 32)
	if err != nil {
		log.Fatalf("pepper init error: %v", err)
	}
	jwtSecret, err := loadOrInitSecret("SECNOTE_JWT_SECRET", filepath.Join(*dataDir, "jwt.key"), 32)
	if err != nil {
		log.Fatalf("jwt secret init error: %v", err)
	}
	urlSecret, err := loadOrInitSecret("SECNOTE_URL_SECRET", filepath.Join(*dataDir, "url_hmac.key"), 32)
	if err != nil {
		log.Fatalf("url secret init error: %v", err)
	}

	dbPath := filepath.Join(*dataDir, "secnote.db")
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("sqlite open error: %v", err)
	}
	defer st.Close()

	srv, err := server.New(st, server.Config{
		Pepper:      pepper,
		JWTSecret:   jwtSecret,
		URLSecret:   urlSecret,
		JWTTTL:      *jwtTTL,
		ArgonParams: crypto.DefaultArgon2Params(),
		ShareGrace:  0,
	})
	if err != nil {
		log.Fatalf("server init error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.StartReaper(ctx, *reapInterval)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("[secnote-server] listening on http://%s (SQLite: %s)", *addr, dbPath)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[secnote-server] shutting down gracefully...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
