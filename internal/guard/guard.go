// Package guard implements a local, authenticated webhook receipt service.
package guard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxBody  = 64 << 10
	DefaultCapacity = 10000
)

var (
	identifier       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	noncePattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
	timestampPattern = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)
	sigPattern       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Config struct {
	Key        []byte
	MaxBody    int64
	Capacity   int
	MaxAge     time.Duration
	FutureSkew time.Duration
	Retention  time.Duration
	Now        func() time.Time
	Logger     *log.Logger
}

type Guard struct {
	cfg      Config
	mu       sync.Mutex
	nonces   map[string]time.Time
	events   map[string]receipt
	counters metrics
}
type receipt struct {
	hash    [32]byte
	expires time.Time
}
type metrics struct {
	accepted  atomic.Uint64
	duplicate atomic.Uint64
	rejected  atomic.Uint64
	replay    atomic.Uint64
	conflict  atomic.Uint64
	capacity  atomic.Uint64
}

type Event struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

func New(cfg Config) (*Guard, error) {
	if len(cfg.Key) < 32 || len(cfg.Key) > 64 {
		return nil, errors.New("key must contain 32–64 random bytes")
	}
	cfg.Key = bytes.Clone(cfg.Key)
	if cfg.MaxBody == 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	if cfg.Capacity == 0 {
		cfg.Capacity = DefaultCapacity
	}
	if cfg.MaxAge == 0 {
		cfg.MaxAge = 5 * time.Minute
	}
	if cfg.FutureSkew == 0 {
		cfg.FutureSkew = 30 * time.Second
	}
	if cfg.Retention == 0 {
		cfg.Retention = 15 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxBody < 1 || cfg.MaxBody > 1<<20 || cfg.Capacity < 1 || cfg.Capacity > 100000 ||
		cfg.MaxAge < time.Second || cfg.FutureSkew < 0 || cfg.Retention < cfg.MaxAge+cfg.FutureSkew {
		return nil, errors.New("invalid resource limits")
	}
	return &Guard{cfg: cfg, nonces: make(map[string]time.Time), events: make(map[string]receipt)}, nil
}

// Sign returns an envelope signature over the exact HTTP body bytes.
func Sign(key []byte, timestamp, nonce string, raw []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("webhook-guard-v1\n"))
	m.Write([]byte(timestamp))
	m.Write([]byte("\n"))
	m.Write([]byte(nonce))
	m.Write([]byte("\n"))
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil))
}

func (g *Guard) Handler() http.Handler {
	// No catch-all routing or redirect handling; exact paths only.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch r.URL.Path {
		case "/health":
			if r.Method != http.MethodGet {
				g.reply(w, 405, "method_not_allowed")
				return
			}
			g.reply(w, 200, "healthy")
		case "/metrics":
			if r.Method != http.MethodGet {
				g.reply(w, 405, "method_not_allowed")
				return
			}
			writeJSON(w, 200, map[string]uint64{
				"accepted":            g.counters.accepted.Load(),
				"duplicates":          g.counters.duplicate.Load(),
				"rejected":            g.counters.rejected.Load(),
				"replays":             g.counters.replay.Load(),
				"conflicts":           g.counters.conflict.Load(),
				"capacity_rejections": g.counters.capacity.Load(),
			})
		case "/webhooks":
			start := time.Now()
			status, code := g.receive(w, r)
			g.reply(w, status, code)
			if g.cfg.Logger != nil {
				g.cfg.Logger.Printf("webhook status=%d outcome=%s duration_ms=%d", status, code, time.Since(start).Milliseconds())
			}
		default:
			g.reply(w, 404, "not_found")
		}
	})
}

func (g *Guard) reply(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"ok": status < 400, "code": code})
}
func writeJSON(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}
func (g *Guard) reject(status int, code string) (int, string) {
	g.counters.rejected.Add(1)
	return status, code
}
func header(r *http.Request, name string) string {
	values := r.Header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func (g *Guard) receive(w http.ResponseWriter, r *http.Request) (int, string) {
	if r.Method != http.MethodPost {
		return g.reject(405, "method_not_allowed")
	}
	if r.URL.RawQuery != "" {
		return g.reject(400, "query_not_allowed")
	}
	typ, _, err := mime.ParseMediaType(header(r, "Content-Type"))
	if err != nil || typ != "application/json" {
		return g.reject(415, "unsupported_media_type")
	}
	if r.ContentLength > g.cfg.MaxBody {
		return g.reject(413, "body_too_large")
	}
	ts, nonce, sig := header(r, "X-Webhook-Timestamp"), header(r, "X-Webhook-Nonce"), header(r, "X-Webhook-Signature")
	if !timestampPattern.MatchString(ts) || !noncePattern.MatchString(nonce) || !sigPattern.MatchString(sig) {
		return g.reject(401, "invalid_authentication")
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return g.reject(401, "invalid_authentication")
	}
	now := g.cfg.Now()
	at := time.Unix(unix, 0)
	if at.Before(now.Add(-g.cfg.MaxAge)) || at.After(now.Add(g.cfg.FutureSkew)) {
		return g.reject(401, "timestamp_outside_window")
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.cfg.MaxBody))
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		return g.reject(413, "body_too_large")
	}
	if err != nil {
		return g.reject(400, "invalid_body")
	}
	expected, _ := hex.DecodeString(Sign(g.cfg.Key, ts, nonce, raw))
	given, _ := hex.DecodeString(sig)
	if !hmac.Equal(expected, given) {
		return g.reject(401, "invalid_authentication")
	}
	event, err := parseEvent(raw)
	if err != nil {
		return g.reject(400, "invalid_event")
	}
	return g.claim(now, nonce, event.ID, sha256.Sum256(raw))
}

// parseEvent rejects duplicate/unknown top-level keys and trailing JSON. Payload
// is an opaque object, never evaluated, stored or forwarded.
func parseEvent(raw []byte) (Event, error) {
	bad := errors.New("invalid event")
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return Event{}, bad
	}
	seen := map[string]bool{}
	var event Event
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return Event{}, bad
		}
		seen[key] = true
		switch key {
		case "id":
			err = d.Decode(&event.ID)
		case "type":
			err = d.Decode(&event.Type)
		case "payload":
			err = d.Decode(&event.Payload)
		default:
			return Event{}, bad
		}
		if err != nil {
			return Event{}, bad
		}
	}
	last, err := d.Token()
	if err != nil || last != json.Delim('}') {
		return Event{}, bad
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return Event{}, bad
	}
	payload := bytes.TrimSpace(event.Payload)
	if !identifier.MatchString(event.ID) || !identifier.MatchString(event.Type) || len(payload) < 2 || payload[0] != '{' {
		return Event{}, bad
	}
	return event, nil
}

// claim atomically purges expired entries, rejects replay/conflict, and records
// only an event ID and original body hash. Capacity fails closed: no eviction of
// live entries (which would allow replay). State is deliberately process-local.
func (g *Guard) claim(now time.Time, nonce, eventID string, hash [32]byte) (int, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for n, expiry := range g.nonces {
		if !expiry.After(now) {
			delete(g.nonces, n)
		}
	}
	for id, entry := range g.events {
		if !entry.expires.After(now) {
			delete(g.events, id)
		}
	}
	if _, exists := g.nonces[nonce]; exists {
		g.counters.replay.Add(1)
		return g.reject(409, "replayed_nonce")
	}
	if len(g.nonces) >= g.cfg.Capacity {
		g.counters.capacity.Add(1)
		return g.reject(503, "capacity_exhausted")
	}
	existing, exists := g.events[eventID]
	if !exists && len(g.events) >= g.cfg.Capacity {
		g.counters.capacity.Add(1)
		return g.reject(503, "capacity_exhausted")
	}
	g.nonces[nonce] = now.Add(g.cfg.Retention)
	if exists {
		if !hmac.Equal(existing.hash[:], hash[:]) {
			g.counters.conflict.Add(1)
			return g.reject(409, "event_id_conflict")
		}
		g.counters.duplicate.Add(1)
		return 200, "duplicate"
	}
	g.events[eventID] = receipt{hash: hash, expires: now.Add(g.cfg.Retention)}
	g.counters.accepted.Add(1)
	return 202, "accepted"
}
