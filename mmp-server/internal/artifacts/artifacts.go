// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package artifacts is the server's artifact store (slice 7): client packages an admin uploads, kept as files named
// by their SHA-256 and served at GET /v1/artifacts/{sha256}. The content is bound by the catalog-signed manifest's
// hash (Common 5.4.2), so serving needs no client authentication (the agent API serves the same path with mTLS).
package artifacts

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Store is the artifact directory and its table.
type Store struct {
	DB  *sql.DB
	Dir string
}

// Info is one stored artifact.
type Info struct {
	SHA256     string `json:"sha256"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	UploadedBy string `json:"uploaded_by"`
	UploadedAt string `json:"uploaded_at"`
}

// Upload copies a file into the store under its SHA-256 (a repeated upload of the same content is a no-op) and
// returns its hex digest and size.
func (s *Store) Upload(ctx context.Context, path, actor string) (string, int64, error) {
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		return "", 0, err
	}
	in, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(s.Dir, ".upload-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), in)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.Dir, sum)); err != nil {
		return "", 0, err
	}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT IGNORE INTO artifacts (sha256, name, size, uploaded_by, uploaded_at) VALUES (?, ?, ?, ?, NOW(6))`,
			sum, filepath.Base(path), n, actor)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return nil
		}
		return audit.Append(ctx, tx, actor, "artifact.upload", sum, map[string]any{"name": filepath.Base(path), "size": n})
	})
	return sum, n, err
}

// List lists the stored artifacts, newest first.
func (s *Store) List(ctx context.Context) ([]Info, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT sha256, name, size, uploaded_by, DATE_FORMAT(uploaded_at, '%Y-%m-%dT%H:%i:%sZ')
		FROM artifacts ORDER BY uploaded_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Info{}
	for rows.Next() {
		var i Info
		if err := rows.Scan(&i.SHA256, &i.Name, &i.Size, &i.UploadedBy, &i.UploadedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// ErrNotFound: no such artifact.
var ErrNotFound = errors.New("artifacts: not found")

// Open opens a stored artifact by hex SHA-256.
func (s *Store) Open(ctx context.Context, sum string) (*os.File, *Info, error) {
	if !hexRe.MatchString(sum) {
		return nil, nil, ErrNotFound
	}
	var i Info
	err := s.DB.QueryRowContext(ctx, "SELECT sha256, name, size FROM artifacts WHERE sha256 = ?", sum).Scan(&i.SHA256, &i.Name, &i.Size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(filepath.Join(s.Dir, sum))
	if err != nil {
		return nil, nil, fmt.Errorf("artifacts: %s listed but unreadable: %w", sum, err)
	}
	return f, &i, nil
}

// Serve is GET /v1/artifacts/{sha256}: the file, with range requests, or 404.
func (s *Store) Serve(w http.ResponseWriter, r *http.Request) {
	f, info, err := s.Open(r.Context(), r.PathValue("sha256"))
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("ETag", `"`+info.SHA256+`"`)
	http.ServeContent(w, r, "", time.Time{}, f)
}

// Handler serves GET /v1/artifacts/{sha256} alone (the artifact listener).
func (s *Store) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/artifacts/{sha256}", s.Serve)
	return mux
}

// ServeTLS serves Handler on ln until ctx ends: TLS 1.2 or later with the server certificate, no client certificate.
func (s *Store) ServeTLS(ctx context.Context, ln net.Listener, certFile, keyFile string, logger *log.Logger) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	// No ReadTimeout or WriteTimeout: GET has no body, and a package download may take long. Idle connections close.
	srv := &http.Server{Handler: s.Handler(), TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, ErrorLog: logger,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sh)
	}()
	err = srv.Serve(tls.NewListener(ln, cfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
