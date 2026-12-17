package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

var uuid4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type encryptedEvent struct {
	ID         string `json:"event_id"`
	Nonce      []byte `json:"nonce_b64"`
	Ciphertext []byte `json:"ciphertext_b64"`
}
type record struct {
	encryptedEvent
	Seq     int64  `json:"seq"`
	Device  string `json:"device_id"`
	Created int64  `json:"created_at"`
}

// A byte cap alone still allows millions of tiny array elements. Stop before
// allocating a slice for the rest of an oversized batch.
type eventBatch []encryptedEvent

func (batch *eventBatch) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return errors.New("expected events array")
	}
	for d.More() {
		if len(*batch) >= 500 {
			return errors.New("event batch too large")
		}
		var e encryptedEvent
		if err := d.Decode(&e); err != nil {
			return err
		}
		*batch = append(*batch, e)
	}
	_, err := d.Token()
	return err
}

func (s *server) appendEvents(w http.ResponseWriter, r *http.Request) {
	var batch struct {
		Events eventBatch `json:"events"`
	}
	if !decode(w, r, &batch, 8<<20) {
		return
	}
	if len(batch.Events) == 0 || len(batch.Events) > 500 {
		fail(w, 400)
		return
	}
	for _, e := range batch.Events {
		if !uuid4.MatchString(e.ID) || len(e.Nonce) != 12 || len(e.Ciphertext) < 16 || len(e.Ciphertext) > 65536 {
			fail(w, 400)
			return
		}
	}
	device := deviceID(r)
	if device == "" {
		device = "web"
	}
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 500)
		return
	}
	defer tx.Rollback()
	seqs := make([]int64, len(batch.Events))
	for i, e := range batch.Events {
		_, err = tx.Exec(`INSERT INTO events(event_id,device_id,created_at,nonce,ciphertext) VALUES(?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING`, e.ID, device, time.Now().UnixMilli(), e.Nonce, e.Ciphertext)
		if err != nil {
			fail(w, 500)
			return
		}
		var n, c []byte
		if err = tx.QueryRow(`SELECT seq,nonce,ciphertext FROM events WHERE event_id=?`, e.ID).Scan(&seqs[i], &n, &c); err != nil {
			fail(w, 500)
			return
		}
		if !bytes.Equal(e.Nonce, n) || !bytes.Equal(e.Ciphertext, c) {
			fail(w, 409)
			return
		}
	}
	if tx.Commit() != nil {
		fail(w, 500)
		return
	}
	respond(w, 200, map[string]any{"seqs": seqs})
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, limit := int64(0), 500
	var err error
	if q.Has("since") {
		since, err = strconv.ParseInt(q.Get("since"), 10, 64)
	}
	if err == nil && q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
	}
	if err != nil || since < 0 || limit < 1 || limit > 500 {
		fail(w, 400)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT seq,event_id,device_id,created_at,nonce,ciphertext FROM events WHERE seq>? ORDER BY seq LIMIT ?`, since, limit)
	if err != nil {
		fail(w, 500)
		return
	}
	defer rows.Close()
	result := []record{}
	for rows.Next() {
		var e record
		if rows.Scan(&e.Seq, &e.ID, &e.Device, &e.Created, &e.Nonce, &e.Ciphertext) != nil {
			fail(w, 500)
			return
		}
		result = append(result, e)
	}
	if rows.Err() != nil {
		fail(w, 500)
		return
	}
	respond(w, 200, map[string]any{"events": result})
}
