package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testKey = bytes.Repeat([]byte{0x42}, 32) // Synthetic test-only key.
var body = []byte(`{"id":"demo-001","type":"demo.created","payload":{"label":"fictional"}}`)
var fixed = time.Unix(1800000000, 0)

func setup(t *testing.T, cfg Config) (*Guard, http.Handler) {
	t.Helper()
	cfg.Key = testKey
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return fixed }
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g, g.Handler()
}
func signed(raw []byte, ts time.Time, nonce string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(raw))
	timestamp := fmt.Sprint(ts.Unix())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Webhook-Timestamp", timestamp)
	req.Header.Set("X-Webhook-Nonce", nonce)
	req.Header.Set("X-Webhook-Signature", Sign(testKey, timestamp, nonce, raw))
	return req
}
func nonce(n int) string { return fmt.Sprintf("synthetic_nonce_%08d", n) }
func send(h http.Handler, r *http.Request) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var result struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	return w.Code, result.Code
}
func expect(t *testing.T, h http.Handler, r *http.Request, want int, code string) {
	t.Helper()
	got, c := send(h, r)
	if got != want || c != code {
		t.Fatalf("got %d/%s, want %d/%s", got, c, want, code)
	}
}
func TestAccept(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
}
func TestInvalidSignature(t *testing.T) {
	_, h := setup(t, Config{})
	r := signed(body, fixed, nonce(1))
	r.Header.Set("X-Webhook-Signature", strings.Repeat("0", 64))
	expect(t, h, r, 401, "invalid_authentication")
	// Bad authentication cannot reserve a nonce.
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
}
func TestTamperedBody(t *testing.T) {
	_, h := setup(t, Config{})
	r := signed(body, fixed, nonce(1))
	r.Body = ioBody(`{"id":"other","type":"test","payload":{}}`)
	expect(t, h, r, 401, "invalid_authentication")
}

type readerBody struct{ *strings.Reader }

func (readerBody) Close() error  { return nil }
func ioBody(s string) readerBody { return readerBody{strings.NewReader(s)} }
func TestMissingHeaders(t *testing.T) {
	_, h := setup(t, Config{})
	r := signed(body, fixed, nonce(1))
	r.Header.Del("X-Webhook-Nonce")
	expect(t, h, r, 401, "invalid_authentication")
}
func TestDuplicateHeader(t *testing.T) {
	_, h := setup(t, Config{})
	r := signed(body, fixed, nonce(1))
	r.Header.Add("X-Webhook-Nonce", nonce(1))
	expect(t, h, r, 401, "invalid_authentication")
}
func TestTimestampPast(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed.Add(-301*time.Second), nonce(1)), 401, "timestamp_outside_window")
}
func TestTimestampFuture(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed.Add(31*time.Second), nonce(1)), 401, "timestamp_outside_window")
}
func TestReplay(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
	expect(t, h, signed(body, fixed, nonce(1)), 409, "replayed_nonce")
}
func TestIdempotency(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
	expect(t, h, signed(body, fixed, nonce(2)), 200, "duplicate")
}
func TestEventConflict(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
	expect(t, h, signed([]byte(`{"id":"demo-001","type":"demo.changed","payload":{}}`), fixed, nonce(2)), 409, "event_id_conflict")
}
func TestBodyLimitDeclared(t *testing.T) {
	_, h := setup(t, Config{MaxBody: 32})
	expect(t, h, signed(body, fixed, nonce(1)), 413, "body_too_large")
}
func TestBodyLimitStream(t *testing.T) {
	_, h := setup(t, Config{MaxBody: 32})
	r := signed(body, fixed, nonce(1))
	r.ContentLength = -1
	expect(t, h, r, 413, "body_too_large")
}
func TestInvalidJSON(t *testing.T) {
	_, h := setup(t, Config{})
	cases := []string{
		`{"id":`, `[]`, `{"id":"x","type":"t","payload":[]} `, `{"id":"x","type":"t","payload":{}}{}`,
		`{"id":"x","id":"y","type":"t","payload":{}}`, `{"id":"x","type":"t","payload":{},"unknown":0}`,
		`{"id":"x","type":"t","payload":null}`, `{"id":"x","type":"t"}`, `{"id":"bad id","type":"t","payload":{}}`,
	}
	for i, s := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) { expect(t, h, signed([]byte(s), fixed, nonce(i)), 400, "invalid_event") })
	}
}
func TestContentType(t *testing.T) {
	_, h := setup(t, Config{})
	r := signed(body, fixed, nonce(1))
	r.Header.Set("Content-Type", "text/plain")
	expect(t, h, r, 415, "unsupported_media_type")
}
func TestMethodsAndRoutes(t *testing.T) {
	_, h := setup(t, Config{})
	expect(t, h, httptest.NewRequest("GET", "/webhooks", nil), 405, "method_not_allowed")
	expect(t, h, httptest.NewRequest("GET", "/health", nil), 200, "healthy")
	expect(t, h, httptest.NewRequest("POST", "/health", nil), 405, "method_not_allowed")
	expect(t, h, httptest.NewRequest("GET", "/other", nil), 404, "not_found")
	r := signed(body, fixed, nonce(1))
	r.URL.RawQuery = "action=run"
	expect(t, h, r, 400, "query_not_allowed")
}
func TestCapacityFailsClosed(t *testing.T) {
	_, h := setup(t, Config{Capacity: 1})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
	expect(t, h, signed(body, fixed, nonce(2)), 503, "capacity_exhausted")
	expect(t, h, signed(body, fixed, nonce(1)), 409, "replayed_nonce")
}
func TestRetentionExpiration(t *testing.T) {
	now := fixed
	_, h := setup(t, Config{Capacity: 1, Now: func() time.Time { return now }})
	expect(t, h, signed(body, now, nonce(1)), 202, "accepted")
	now = now.Add(16 * time.Minute)
	expect(t, h, signed(body, now, nonce(1)), 202, "accepted") // new signed timestamp, retention ended.
}
func TestConcurrentSameNonce(t *testing.T) {
	_, h := setup(t, Config{})
	var ok, replay, bad atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, c := send(h, signed(body, fixed, nonce(1)))
			switch {
			case s == 202:
				ok.Add(1)
			case s == 409 && c == "replayed_nonce":
				replay.Add(1)
			default:
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || replay.Load() != 31 || bad.Load() != 0 {
		t.Fatalf("accept=%d replay=%d bad=%d", ok.Load(), replay.Load(), bad.Load())
	}
}
func TestConcurrentEventId(t *testing.T) {
	_, h := setup(t, Config{})
	var ok, duplicate, bad atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, c := send(h, signed(body, fixed, nonce(i)))
			switch {
			case s == 202:
				ok.Add(1)
			case s == 200 && c == "duplicate":
				duplicate.Add(1)
			default:
				bad.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if ok.Load() != 1 || duplicate.Load() != 31 || bad.Load() != 0 {
		t.Fatalf("accept=%d duplicate=%d bad=%d", ok.Load(), duplicate.Load(), bad.Load())
	}
}
func TestMetricsAndLogs(t *testing.T) {
	var logs bytes.Buffer
	_, h := setup(t, Config{Logger: log.New(&logs, "", 0)})
	expect(t, h, signed(body, fixed, nonce(1)), 202, "accepted")
	expect(t, h, signed(body, fixed, nonce(1)), 409, "replayed_nonce")
	expect(t, h, signed(body, fixed, nonce(2)), 200, "duplicate")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	var m map[string]uint64
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	if m["accepted"] != 1 || m["duplicates"] != 1 || m["replays"] != 1 || m["rejected"] != 1 {
		t.Fatal(m)
	}
	for _, secret := range []string{"fictional", "demo-001", nonce(1), Sign(testKey, fmt.Sprint(fixed.Unix()), nonce(1), body)} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("sensitive value logged")
		}
	}
}
func TestInvalidConfiguration(t *testing.T) {
	for _, cfg := range []Config{{Key: []byte("short")}, {Key: testKey, Capacity: -1}, {Key: testKey, Retention: time.Second}} {
		if _, err := New(cfg); err == nil {
			t.Fatal("must fail closed")
		}
	}
}
