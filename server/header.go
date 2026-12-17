package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

type envelope struct {
	Version int `json:"version"`
	KDF     struct {
		Alg         string `json:"alg"`
		Memory      int    `json:"m_kib"`
		Iterations  int    `json:"t"`
		Parallelism int    `json:"p"`
		Salt        []byte `json:"salt_b64"`
	} `json:"kdf"`
	Wrap struct {
		Alg        string `json:"alg"`
		Nonce      []byte `json:"nonce_b64"`
		Ciphertext []byte `json:"ciphertext_b64"`
	} `json:"wrap"`
}

func (h envelope) valid() bool {
	k, a := h.KDF, h.Wrap
	return h.Version == 1 && k.Alg == "argon2id" && k.Memory == 65536 && k.Iterations == 3 && k.Parallelism == 1 && len(k.Salt) == 16 && a.Alg == "aes-256-gcm" && len(a.Nonce) == 12 && len(a.Ciphertext) == 48
}

func saveHeader(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".header-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}
func headerTag(data []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(data)) }

func (s *server) header(w http.ResponseWriter, r *http.Request) {
	put := r.Method == "PUT"
	var h envelope
	if put {
		if !decode(w, r, &h, 8192) {
			return
		}
		if !h.valid() {
			fail(w, 400)
			return
		}
	}
	path := filepath.Join(s.dir, "vault.header")
	s.headerMu.Lock()
	defer s.headerMu.Unlock()
	data, err := os.ReadFile(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		fail(w, 500)
		return
	}
	tag := headerTag(data)
	if missing {
		tag = `"0"`
	}
	w.Header().Set("ETag", tag)
	if !put {
		if missing {
			fail(w, 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
		return
	}
	// Version 1 describes the envelope format, never the write revision.
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != tag {
		fail(w, 412)
		return
	}
	data, err = json.Marshal(h)
	if err != nil || saveHeader(path, data) != nil {
		fail(w, 500)
		return
	}
	w.Header().Set("ETag", headerTag(data))
	w.WriteHeader(204)
}
