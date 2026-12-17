package main

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	blobOverhead  = 12 + 16
	blobChunkSize = 2<<20 + blobOverhead
)

var blobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *server) blobs(m *http.ServeMux) {
	m.HandleFunc("PUT /api/v1/blobs/{id}/chunks/{index}", limited(12, s.putBlobChunk))
	m.HandleFunc("POST /api/v1/blobs/{id}/commit", s.commitBlob)
	m.HandleFunc("GET /api/v1/blobs/{id}", s.getBlob)
	m.HandleFunc("POST /api/v1/blobs/purge", s.webOnly(s.purgeBlobs))
}

func (s *server) blobPath(id string) string {
	return filepath.Join(s.dir, "blobs", id)
}

func (s *server) initBlobs() error {
	if err := os.MkdirAll(s.blobPath(""), 0700); err != nil {
		return err
	}
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS blobs (
		blob_id TEXT PRIMARY KEY, enc_size INTEGER NOT NULL,
		state TEXT NOT NULL CHECK(state IN ('uploading','ready','deleted')), updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS blob_chunks (
		blob_id TEXT NOT NULL, idx INTEGER NOT NULL, size INTEGER NOT NULL,
		PRIMARY KEY(blob_id, idx)
	) WITHOUT ROWID`)
	if err != nil {
		return err
	}
	// A rename can survive a crash before the ready transaction, and a
	// deletion tombstone can survive before unlink. Replay both idempotently
	// for files actually present on disk.
	entries, err := os.ReadDir(s.blobPath(""))
	if err != nil {
		return err
	}
	onDisk := make(map[string]struct{})
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".part")
		if blobIDPattern.MatchString(id) {
			onDisk[id] = struct{}{}
		}
	}
	for id := range onDisk {
		var state string
		err := s.db.QueryRow(`SELECT state FROM blobs WHERE blob_id=?`, id).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if state == "deleted" {
			err = s.unlinkBlob(id)
		} else if state == "uploading" {
			_, err = s.finishRenamedBlob(id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *server) syncBlobDir() error {
	return syncDir(s.blobPath(""))
}

func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Only commit creates extensionless files, after validating every chunk.
func (s *server) finishRenamedBlob(id string) (bool, error) {
	info, err := os.Stat(s.blobPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.syncBlobDir(); err != nil {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE blobs SET state='ready', enc_size=?, updated_at=? WHERE blob_id=? AND state='uploading'`, info.Size(), time.Now().UnixMilli(), id); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM blob_chunks WHERE blob_id=?`, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (s *server) beginUpload(id string) {
	s.blobMu.Lock()
	if s.uploading == nil {
		s.uploading = make(map[string]int)
	}
	s.uploading[id]++
	s.blobMu.Unlock()
}

func (s *server) endUpload(id string) {
	s.blobMu.Lock()
	if n := s.uploading[id]; n <= 1 {
		delete(s.uploading, id)
	} else {
		s.uploading[id] = n - 1
	}
	s.blobMu.Unlock()
}

func (s *server) putBlobChunk(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	index, err := strconv.ParseUint(r.PathValue("index"), 10, 32)
	if !blobIDPattern.MatchString(id) || err != nil {
		fail(w, 400)
		return
	}
	s.beginUpload(id)
	defer s.endUpload(id)
	// Do not hold the storage lock while waiting for a network upload.
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, blobChunkSize))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		fail(w, 413)
		return
	}
	if err != nil || len(data) < blobOverhead {
		fail(w, 400)
		return
	}
	s.blobMu.Lock()
	status := s.writeBlobChunk(id, int64(index), data)
	s.blobMu.Unlock()
	if status != 204 {
		fail(w, status)
		return
	}
	w.WriteHeader(204)
}

func (s *server) writeBlobChunk(id string, index int64, data []byte) int {
	var state string
	err := s.db.QueryRow(`SELECT state FROM blobs WHERE blob_id=?`, id).Scan(&state)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := s.db.Exec(`INSERT INTO blobs VALUES (?,0,'uploading',?)`, id, time.Now().UnixMilli()); err != nil {
			return 500
		}
	case err != nil:
		return 500
	case state != "uploading":
		return 409
	default:
		if done, err := s.finishRenamedBlob(id); err != nil {
			return 500
		} else if done {
			return 409
		}
	}
	// Invalidate a retry before overwriting. If the part disappeared, none
	// of its old receipts can be trusted, even after a new sparse write.
	path := s.blobPath(id) + ".part"
	_, err = os.Stat(path)
	newPart := errors.Is(err, os.ErrNotExist)
	if err != nil && !newPart {
		return 500
	}
	if newPart {
		_, err = s.db.Exec(`DELETE FROM blob_chunks WHERE blob_id=?`, id)
	} else {
		_, err = s.db.Exec(`DELETE FROM blob_chunks WHERE blob_id=? AND idx=?`, id, index)
	}
	if err != nil {
		return 500
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return 500
	}
	if _, err = f.WriteAt(data, index*blobChunkSize); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return 500
	}
	if newPart && s.syncBlobDir() != nil {
		return 500
	}
	if _, err := s.db.Exec(`INSERT INTO blob_chunks VALUES (?,?,?)`, id, index, len(data)); err != nil {
		return 500
	}
	if _, err := s.db.Exec(`UPDATE blobs SET updated_at=? WHERE blob_id=?`, time.Now().UnixMilli(), id); err != nil {
		return 500
	}
	return 204
}

func (s *server) commitBlob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Size   int64 `json:"enc_size"`
		Chunks int64 `json:"chunks"`
	}
	if !decode(w, r, &req, 4096) {
		return
	}
	if !blobIDPattern.MatchString(id) || req.Chunks < 1 || req.Chunks > 1<<32 ||
		req.Size < (req.Chunks-1)*blobChunkSize+blobOverhead || req.Size > req.Chunks*blobChunkSize {
		fail(w, 400)
		return
	}
	s.blobMu.Lock()
	status := s.publishBlob(id, req.Size, req.Chunks)
	s.blobMu.Unlock()
	if status != 204 {
		fail(w, status)
		return
	}
	w.WriteHeader(204)
}

func (s *server) publishBlob(id string, size, chunks int64) int {
	var state string
	var stored int64
	err := s.db.QueryRow(`SELECT state, enc_size FROM blobs WHERE blob_id=?`, id).Scan(&state, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return 404
	}
	if err != nil {
		return 500
	}
	if state == "ready" && stored == size {
		return 204
	}
	if state != "uploading" {
		return 409
	}
	// File length alone cannot distinguish a sparse hole from uploaded data.
	var count, valid int64
	err = s.db.QueryRow(`SELECT count(*), count(CASE WHEN
		(idx >= 0 AND idx < ? AND size = ?) OR (idx = ? AND size = ?) THEN 1 END)
		FROM blob_chunks WHERE blob_id=?`, chunks-1, blobChunkSize, chunks-1, size-(chunks-1)*blobChunkSize, id).Scan(&count, &valid)
	if err != nil {
		return 500
	}
	if count != chunks || valid != chunks {
		return 409
	}
	path := s.blobPath(id)
	if done, err := s.finishRenamedBlob(id); err != nil {
		return 500
	} else if done {
		return 204
	}
	f, err := os.OpenFile(path+".part", os.O_WRONLY, 0)
	if err != nil {
		return 500
	}
	info, err := f.Stat()
	if err != nil || info.Size() < size {
		f.Close()
		return 500
	}
	// A shorter retry of the last chunk can leave a stale suffix.
	if err = f.Truncate(size); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return 500
	}
	if err := os.Rename(path+".part", path); err != nil {
		return 500
	}
	if done, err := s.finishRenamedBlob(id); err != nil || !done {
		return 500
	}
	return 204
}

func (s *server) getBlob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !blobIDPattern.MatchString(id) {
		fail(w, 400)
		return
	}
	s.blobMu.Lock()
	var size int64
	err := s.db.QueryRow(`SELECT enc_size FROM blobs WHERE blob_id=? AND state='ready'`, id).Scan(&size)
	var f *os.File
	if err == nil {
		f, err = os.Open(s.blobPath(id))
	}
	s.blobMu.Unlock()
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404)
		return
	}
	if err != nil {
		fail(w, 500)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() != size {
		fail(w, 500)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

func (s *server) purgeBlobs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"blob_ids"`
	}
	if !decode(w, r, &req, 1<<20) {
		return
	}
	if req.IDs == nil || len(req.IDs) > 500 {
		fail(w, 400)
		return
	}
	for _, id := range req.IDs {
		if !blobIDPattern.MatchString(id) {
			fail(w, 400)
			return
		}
	}
	s.blobMu.Lock()
	err := s.deleteBlobs(req.IDs)
	s.blobMu.Unlock()
	if err != nil {
		fail(w, 500)
		return
	}
	w.WriteHeader(204)
}

func (s *server) deleteBlobs(ids []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	for _, id := range ids {
		if _, err := tx.Exec(`INSERT INTO blobs VALUES (?,0,'deleted',?) ON CONFLICT(blob_id)
			DO UPDATE SET state='deleted', updated_at=excluded.updated_at`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM blob_chunks WHERE blob_id=?`, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	var cleanup error
	for _, id := range ids {
		cleanup = errors.Join(cleanup, s.unlinkBlob(id))
	}
	return errors.Join(cleanup, s.syncBlobDir())
}

func (s *server) unlinkBlob(id string) error {
	path := s.blobPath(id)
	var cleanup error
	for _, name := range []string{path, path + ".part"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup = errors.Join(cleanup, err)
		}
	}
	return cleanup
}
