package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

func parseMaintenanceConfig(getenv func(string) string) (ttl time.Duration, dryRun bool, err error) {
	rawTTL := strings.TrimSpace(getenv("VAULT_PART_TTL"))
	if rawTTL == "" {
		return 0, false, nil
	}
	ttl, err = time.ParseDuration(rawTTL)
	if err != nil || ttl < time.Minute {
		return 0, false, errors.New("VAULT_PART_TTL must be a valid duration of at least 1m")
	}
	if rawDry := strings.TrimSpace(getenv("VAULT_PART_DRY_RUN")); rawDry != "" {
		dryRun, err = strconv.ParseBool(rawDry)
		if err != nil {
			return 0, false, errors.New("VAULT_PART_DRY_RUN must be a boolean")
		}
	}
	return ttl, dryRun, nil
}

func (s *server) startMaintenance(ctx context.Context, getenv func(string) string) error {
	ttl, dryRun, err := parseMaintenanceConfig(getenv)
	if err != nil || ttl == 0 {
		return err
	}
	if _, err := s.pruneStaleParts(time.Now(), ttl, dryRun); err != nil {
		return err
	}
	interval := ttl / 2
	if interval > 6*time.Hour {
		interval = 6 * time.Hour
	}
	if interval < time.Minute {
		interval = time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := s.pruneStaleParts(time.Now(), ttl, dryRun); err != nil {
					log.Printf("maintenance: %v", err)
				}
			}
		}
	}()
	return nil
}

func (s *server) pruneStaleParts(now time.Time, ttl time.Duration, dryRun bool) (int, error) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	cutoff := now.Add(-ttl).UnixMilli()
	rows, err := s.db.Query(`SELECT blob_id FROM blobs WHERE state='uploading' AND updated_at<=?`, cutoff)
	if err != nil {
		return 0, err
	}
	var candidates []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	// Release the sole SQLite connection before issuing further statements.
	if err := rows.Close(); err != nil {
		return 0, err
	}

	var stale []string
	for _, id := range candidates {
		if !blobIDPattern.MatchString(id) || s.uploading[id] > 0 {
			continue
		}
		if _, err := os.Stat(s.blobPath(id)); err == nil {
			if _, err := s.finishRenamedBlob(id); err != nil {
				return 0, err
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if info, err := os.Stat(s.blobPath(id) + ".part"); err == nil {
			if info.ModTime().UnixMilli() > cutoff {
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		stale = append(stale, id)
	}

	entries, err := os.ReadDir(s.blobPath(""))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	var orphanFiles []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".part") {
			continue
		}
		id := strings.TrimSuffix(name, ".part")
		if !blobIDPattern.MatchString(id) || s.uploading[id] > 0 {
			continue
		}
		if _, err := os.Stat(s.blobPath(id)); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		var exists int
		err := s.db.QueryRow(`SELECT 1 FROM blobs WHERE blob_id=?`, id).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		info, err := entry.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, err
		}
		if info.IsDir() || info.ModTime().UnixMilli() > cutoff {
			continue
		}
		orphanFiles = append(orphanFiles, id)
	}

	total := len(stale) + len(orphanFiles)
	if dryRun {
		if total > 0 {
			log.Printf("maintenance dry-run: would prune %d stale partial upload(s)", total)
		}
		return total, nil
	}
	if total == 0 {
		return 0, nil
	}

	for _, id := range stale {
		if err := os.Remove(s.blobPath(id) + ".part"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	for _, id := range orphanFiles {
		if err := os.Remove(s.blobPath(id) + ".part"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}

	if len(stale) > 0 {
		tx, err := s.db.Begin()
		if err != nil {
			return 0, err
		}
		defer tx.Rollback()
		for _, id := range stale {
			if _, err := tx.Exec(`DELETE FROM blob_chunks WHERE blob_id=?`, id); err != nil {
				return 0, err
			}
			if _, err := tx.Exec(`DELETE FROM blobs WHERE blob_id=? AND state='uploading'`, id); err != nil {
				return 0, err
			}
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	if err := s.syncBlobDir(); err != nil {
		return 0, err
	}
	log.Printf("maintenance: pruned %d stale partial upload(s)", total)
	return total, nil
}
