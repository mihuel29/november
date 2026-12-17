package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

const (
	testBlobA = "0123456789abcdef0123456789abcdef"
	testBlobB = "ffffffffffffffffffffffffffffffff"
)

func blobRequest(t *testing.T, h http.Handler, method, path string, body []byte, rng string, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "/api/v1/blobs/"+path, bytes.NewReader(body))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
	}
	if rng != "" {
		r.Header.Set("Range", rng)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d; body %.200s", method, path, w.Code, want, w.Body.Bytes())
	}
	return w
}

func TestBlobUploadAndRange(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	first := bytes.Repeat([]byte{0x93}, 2097180)
	last := bytes.Repeat([]byte{0xf4}, 37)
	size := len(first) + len(last)
	commit := []byte(fmt.Sprintf(`{"enc_size":%d,"chunks":2}`, size))
	// A sparse part already has the final length, but lacks chunk zero.
	blobRequest(t, h, "PUT", testBlobA+"/chunks/1", last, "", 204)
	blobRequest(t, h, "GET", testBlobA, nil, "", 404)
	blobRequest(t, h, "POST", testBlobA+"/commit", commit, "", 409)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", last, "", 204)
	blobRequest(t, h, "POST", testBlobA+"/commit", commit, "", 409)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", first, "", 204)
	blobRequest(t, h, "POST", testBlobA+"/commit", []byte(`{"enc_size":2097216,"chunks":2}`), "", 409)
	blobRequest(t, h, "POST", testBlobA+"/commit", commit, "", 204)
	blobRequest(t, h, "POST", testBlobA+"/commit", commit, "", 204)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", last, "", 409)
	if _, err := os.Stat(s.blobPath(testBlobA) + ".part"); !os.IsNotExist(err) {
		t.Fatalf("part after commit: %v", err)
	}
	w := blobRequest(t, h, "GET", testBlobA, nil, "bytes=2097178-2097181", 206)
	if w.Header().Get("Content-Range") != "bytes 2097178-2097181/2097217" || !bytes.Equal(w.Body.Bytes(), []byte{0x93, 0x93, 0xf4, 0xf4}) {
		t.Fatalf("bad cross-chunk range: %v %x", w.Header(), w.Body.Bytes())
	}
	blobRequest(t, h, "GET", testBlobA, nil, "bytes=2097217-", 416)
	w = blobRequest(t, h, "HEAD", testBlobA, nil, "", 200)
	if w.Header().Get("Content-Length") != strconv.Itoa(size) || w.Body.Len() != 0 {
		t.Fatal("incorrect HEAD response")
	}
	w = blobRequest(t, h, "GET", testBlobA, nil, "", 200)
	if w.Header().Get("Content-Type") != "application/octet-stream" || !bytes.Equal(w.Body.Bytes(), append(first, last...)) {
		t.Fatal("incorrect encrypted blob")
	}
}

func TestBlobValidationAndPurge(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	data := bytes.Repeat([]byte{0xba}, 28)
	for _, path := range []string{"bad/chunks/0", "%2e%2e%2fsecret/chunks/0", testBlobA + "/chunks/-1", testBlobA + "/chunks/4294967296"} {
		blobRequest(t, h, "PUT", path, data, "", 400)
	}
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", data[:27], "", 400)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", make([]byte, 2097181), "", 413)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", make([]byte, 99), "", 204)
	blobRequest(t, h, "PUT", testBlobA+"/chunks/0", data, "", 204)
	blobRequest(t, h, "PUT", testBlobB+"/chunks/0", data, "", 204)
	blobRequest(t, h, "POST", testBlobA+"/commit", []byte(`{"enc_size":28,"chunks":2}`), "", 400)
	blobRequest(t, h, "POST", testBlobA+"/commit", []byte(`{"enc_size":28,"chunks":1}`), "", 204)
	blobRequest(t, h, "POST", "purge", []byte(`{"blob_ids":["`+testBlobA+`","../other"]}`), "", 400)
	overLimit := `{"blob_ids":["` + strings.Repeat(testBlobA+`","`, 500) + testBlobA + `"]}`
	blobRequest(t, h, "POST", "purge", []byte(overLimit), "", 400)
	if w := blobRequest(t, h, "GET", testBlobA, nil, "", 200); !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatal("short retry retained stale tail")
	}
	purge := []byte(`{"blob_ids":["` + testBlobA + `","` + testBlobB + `"]}`)
	blobRequest(t, h, "POST", "purge", purge, "", 204)
	blobRequest(t, h, "POST", "purge", purge, "", 204)
	for _, id := range []string{testBlobA, testBlobB} {
		blobRequest(t, h, "GET", id, nil, "", 404)
		blobRequest(t, h, "PUT", id+"/chunks/0", data, "", 409)
		for _, suffix := range []string{"", ".part"} {
			if _, err := os.Stat(s.blobPath(id) + suffix); !os.IsNotExist(err) {
				t.Fatalf("file left after purge: %s%s: %v", id, suffix, err)
			}
		}
	}
}

func TestBlobRecovery(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	for _, id := range []string{testBlobA, testBlobB} {
		blobRequest(t, h, "PUT", id+"/chunks/0", make([]byte, 30), "", 204)
	}
	// Simulate shutdown between rename and SQL commit, and between SQL
	// deletion and physical removal, respectively.
	if err := os.Rename(s.blobPath(testBlobA)+".part", s.blobPath(testBlobA)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE blobs SET state='deleted' WHERE blob_id=?`, testBlobB); err != nil {
		t.Fatal(err)
	}
	// Historical deleted tombstones without files on disk must not hinder recovery.
	if _, err := s.db.Exec(`INSERT INTO blobs VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',0,'deleted',1)`); err != nil {
		t.Fatal(err)
	}
	if err := s.initBlobs(); err != nil {
		t.Fatal(err)
	}
	blobRequest(t, h, "GET", testBlobA, nil, "", 200)
	blobRequest(t, h, "GET", testBlobB, nil, "", 404)
	if _, err := os.Stat(s.blobPath(testBlobB) + ".part"); !os.IsNotExist(err) {
		t.Fatalf("unrecovered delete: %v", err)
	}
}
