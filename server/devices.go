package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

const pairingTTL = 10 * time.Minute

// Check expiry inside the SQL statement, not before waiting for the DB connection.
const deviceNowMS = `round(unixepoch('subsec') * 1000)`

func (s *server) initDevices() error {
	// NULL means active (unless revoked). No hash or timestamp rewrite for
	// pre-migration devices; restarting must also preserve outstanding invites.
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name='expires_at')`).Scan(&exists)
	if err != nil || exists {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE devices ADD COLUMN expires_at INTEGER`)
	return err
}

// This middleware runs before both the API mux and the static file server.
// Only canonical paths and an exact, unambiguous first-page probe are allowed.
func pendingAllowed(r *http.Request, id string) bool {
	path := r.URL.EscapedPath()
	switch r.Method {
	case http.MethodGet:
		if path == "/api/v1/events" {
			return r.URL.RawQuery == "since=0&limit=1" || r.URL.RawQuery == "limit=1&since=0"
		}
		return path == "/api/v1/devices/me"
	case http.MethodPost:
		return path == "/api/v1/devices/activate"
	case http.MethodDelete:
		return path == "/api/v1/devices/"+id
	}
	return false
}

func (s *server) devices(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/devices", s.webOnly(s.listDevices))
	m.HandleFunc("POST /api/v1/devices", s.webOnly(s.createDevice))
	m.HandleFunc("GET /api/v1/devices/me", deviceIdentity)
	m.HandleFunc("POST /api/v1/devices/activate", s.activateDevice)
	m.HandleFunc("DELETE /api/v1/devices/{id}", s.revokeDevice)
}

type deviceInfo struct {
	ID        string `json:"device_id"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"created_at"`
	RevokedAt *int64 `json:"revoked_at"`
	ExpiresAt *int64 `json:"expires_at"`
	Status    string `json:"status"`
}

func (s *server) listDevices(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT device_id,label,created_at,revoked_at,expires_at
		FROM devices ORDER BY created_at DESC,device_id`)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	now := time.Now().UnixMilli()
	devices := []deviceInfo{}
	for rows.Next() {
		var d deviceInfo
		if err := rows.Scan(&d.ID, &d.Label, &d.CreatedAt, &d.RevokedAt, &d.ExpiresAt); err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		switch {
		case d.RevokedAt != nil:
			d.Status = "revoked"
		case d.ExpiresAt == nil:
			d.Status = "active"
		case *d.ExpiresAt <= now:
			d.Status = "expired"
		default:
			d.Status = "pending"
		}
		devices = append(devices, d)
	}
	if rows.Err() != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	respond(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *server) createDevice(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Label string `json:"label"`
	}
	if !decode(w, r, &input, 4096) {
		return
	}
	label := strings.TrimSpace(input.Label)
	if label == "" || len(label) > 128 {
		fail(w, http.StatusBadRequest)
		return
	}
	var buf [48]byte
	if _, err := rand.Read(buf[:]); err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	id, token := "dev_"+hex.EncodeToString(buf[:16]), hex.EncodeToString(buf[16:])
	now := time.Now()
	expires := now.Add(pairingTTL).UnixMilli()
	_, err := s.db.ExecContext(r.Context(), `INSERT INTO devices(device_id,label,token_hash,created_at,expires_at)
		VALUES(?,?,?,?,?)`, id, label, pendingTokenHash(token), now.UnixMilli(), expires)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	respond(w, http.StatusCreated, map[string]any{"device_id": id, "device_token": token, "expires_at": expires})
}

func deviceIdentity(w http.ResponseWriter, r *http.Request) {
	device := requestDevice(r)
	if device.id == "" {
		fail(w, http.StatusForbidden)
		return
	}
	status := "active"
	if device.pending {
		status = "pending"
	}
	respond(w, http.StatusOK, map[string]string{"device_id": device.id, "status": status})
}

func (s *server) activateDevice(w http.ResponseWriter, r *http.Request) {
	device := requestDevice(r)
	if !device.pending {
		fail(w, http.StatusForbidden)
		return
	}
	var input *struct{}
	if !decode(w, r, &input, 4096) {
		return
	}
	if input == nil { // JSON null is not an empty object.
		fail(w, http.StatusBadRequest)
		return
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	token := hex.EncodeToString(buf[:])
	// Two callers might both have authenticated before either sent its body.
	// Only the winner can replace this exact, still-live invitation.
	result, err := s.db.ExecContext(r.Context(), `UPDATE devices SET token_hash=?,expires_at=NULL
		WHERE device_id=? AND token_hash=? AND revoked_at IS NULL AND expires_at > `+deviceNowMS,
		tokenHash(token), device.id, device.hash)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	if n, err := result.RowsAffected(); err != nil {
		fail(w, http.StatusInternalServerError)
	} else if n != 1 {
		fail(w, http.StatusUnauthorized)
	} else {
		respond(w, http.StatusOK, map[string]string{"device_id": device.id, "device_token": token})
	}
}

func (s *server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	self := requestDevice(r)
	if self.id != "" && self.id != id {
		fail(w, http.StatusForbidden)
		return
	}
	// A pending request that lost the activation race cannot revoke the new token.
	result, err := s.db.ExecContext(r.Context(), `UPDATE devices SET revoked_at=COALESCE(revoked_at,?)
		WHERE device_id=? AND (?='' OR (token_hash=? AND revoked_at IS NULL AND
		(expires_at IS NULL OR expires_at > `+deviceNowMS+`)))`, time.Now().UnixMilli(), id, self.id, self.hash)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	if n, err := result.RowsAffected(); err != nil {
		fail(w, http.StatusInternalServerError)
	} else if n == 0 && self.id != "" {
		fail(w, http.StatusUnauthorized)
	} else if n == 0 {
		fail(w, http.StatusNotFound)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}
