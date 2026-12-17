package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestParseMaintenanceConfig(t *testing.T) {
	if ttl, dry, err := parseMaintenanceConfig(func(string) string { return "" }); err != nil || ttl != 0 || dry {
		t.Fatalf("unexpected unset config: %v %v %v", ttl, dry, err)
	}
	ttl, dry, err := parseMaintenanceConfig(func(k string) string {
		return map[string]string{"VAULT_PART_TTL": "24h", "VAULT_PART_DRY_RUN": "true"}[k]
	})
	if err != nil || ttl != 24*time.Hour || !dry {
		t.Fatalf("unexpected valid config: %v %v %v", ttl, dry, err)
	}
	for _, env := range []map[string]string{
		{"VAULT_PART_TTL": "30s"},
		{"VAULT_PART_TTL": "not-a-duration"},
		{"VAULT_PART_TTL": "1h", "VAULT_PART_DRY_RUN": "maybe"},
	} {
		if _, _, err := parseMaintenanceConfig(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("expected invalid config error for %v", env)
		}
	}
}

func TestPruneStaleParts(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	now := time.Now()
	const (
		staleID   = "11111111111111111111111111111111"
		freshID   = "22222222222222222222222222222222"
		flightID  = "33333333333333333333333333333333"
		renamedID = "44444444444444444444444444444444"
		readyID   = "55555555555555555555555555555555"
		orphanID  = "66666666666666666666666666666666"
	)

	chunk := bytes.Repeat([]byte{0x42}, 32)
	for _, id := range []string{staleID, freshID, flightID, renamedID, readyID} {
		blobRequest(t, h, "PUT", id+"/chunks/0", chunk, "", 204)
	}
	blobRequest(t, h, "POST", readyID+"/commit", []byte(`{"enc_size":32,"chunks":1}`), "", 204)

	// Simulate interrupted rename for renamedID.
	if err := os.Rename(s.blobPath(renamedID)+".part", s.blobPath(renamedID)); err != nil {
		t.Fatal(err)
	}

	// Create an orphan .part file not present in SQLite.
	if err := os.WriteFile(s.blobPath(orphanID)+".part", chunk, 0600); err != nil {
		t.Fatal(err)
	}

	oldTime := now.Add(-2 * time.Hour)
	oldMS := oldTime.UnixMilli()
	for _, id := range []string{staleID, flightID, renamedID, readyID} {
		if _, err := s.db.Exec(`UPDATE blobs SET updated_at=? WHERE blob_id=?`, oldMS, id); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(s.blobPath(id)+".part", oldTime, oldTime)
	}
	if err := os.Chtimes(s.blobPath(orphanID)+".part", oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(s.blobPath(readyID), oldTime, oldTime)
	_ = os.Chtimes(s.blobPath(renamedID), oldTime, oldTime)

	// Mark flightID as actively uploading over HTTP.
	s.beginUpload(flightID)
	defer s.endUpload(flightID)

	// Dry run reports stale + orphan (2) without deleting or altering DB.
	count, err := s.pruneStaleParts(now, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("dry-run count: got %d, want 2", count)
	}
	if _, err := os.Stat(s.blobPath(staleID) + ".part"); err != nil {
		t.Fatal("dry-run deleted stale part")
	}
	if _, err := os.Stat(s.blobPath(orphanID) + ".part"); err != nil {
		t.Fatal("dry-run deleted orphan part")
	}

	// Real prune deletes staleID + orphanID, promotes renamedID, and preserves fresh/flight/ready.
	count, err = s.pruneStaleParts(now, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("prune count: got %d, want 2", count)
	}
	for _, removed := range []string{staleID, orphanID} {
		if _, err := os.Stat(s.blobPath(removed) + ".part"); !os.IsNotExist(err) {
			t.Fatalf("%s.part still exists", removed)
		}
	}
	var cnt int
	if err := s.db.QueryRow(`SELECT count(*) FROM blobs WHERE blob_id=?`, staleID).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("stale row not deleted: cnt=%d err=%v", cnt, err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM blob_chunks WHERE blob_id=?`, staleID).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("stale chunks not deleted: cnt=%d err=%v", cnt, err)
	}
	if _, err := os.Stat(s.blobPath(freshID) + ".part"); err != nil {
		t.Fatal("fresh .part was pruned")
	}
	if _, err := os.Stat(s.blobPath(flightID) + ".part"); err != nil {
		t.Fatal("in-flight .part was pruned")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/blobs/"+readyID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ready blob status: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/blobs/"+renamedID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("renamed blob should have been promoted to ready, got %d", w.Code)
	}
}
