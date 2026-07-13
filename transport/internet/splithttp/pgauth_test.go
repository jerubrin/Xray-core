package splithttp

import (
	"strings"
	"testing"
	"time"
)

func TestPgAuthConfigDetection(t *testing.T) {
	k, s, ok := pgAuthConfig(map[string]string{"X-Pg-Token": "PGAUTH:s3cr3t", "X-Other": "plain"})
	if !ok || k != "X-Pg-Token" || s != "s3cr3t" {
		t.Fatalf("got key=%q secret=%q ok=%v", k, s, ok)
	}
	if _, _, ok := pgAuthConfig(map[string]string{"X-Other": "plain"}); ok {
		t.Fatal("expected gate disabled when no PGAUTH entry")
	}
}

func TestPgAuthValidateRoundTrip(t *testing.T) {
	const secret = "shared-secret"
	now := time.Unix(1_700_000_000, 0)
	token := pgAuthToken(secret, pgAuthBucket(now))

	if !pgAuthValidate(secret, token, now) {
		t.Fatal("current-bucket token should validate")
	}
	// clock skew within one window on either side.
	if !pgAuthValidate(secret, token, now.Add(pgAuthWindow)) {
		t.Fatal("token should validate one window later (skew tolerance)")
	}
	if !pgAuthValidate(secret, token, now.Add(-pgAuthWindow)) {
		t.Fatal("token should validate one window earlier (skew tolerance)")
	}
	// two windows away must fail.
	if pgAuthValidate(secret, token, now.Add(3*pgAuthWindow)) {
		t.Fatal("stale token two windows away must be rejected")
	}
}

func TestPgAuthValidateRejects(t *testing.T) {
	const secret = "shared-secret"
	now := time.Unix(1_700_000_000, 0)

	if pgAuthValidate(secret, "", now) {
		t.Fatal("empty token must be rejected (a stock client sends nothing)")
	}
	if pgAuthValidate(secret, "totally-wrong", now) {
		t.Fatal("wrong token must be rejected")
	}
	// A stock client that copied the literal config value replays the sentinel
	// string itself — that must not authenticate.
	if pgAuthValidate(secret, "PGAUTH:"+secret, now) {
		t.Fatal("replaying the literal configured value must be rejected")
	}
	// Token from a different secret must fail.
	if pgAuthValidate(secret, pgAuthToken("other-secret", pgAuthBucket(now)), now) {
		t.Fatal("token derived from a different secret must be rejected")
	}
}

func TestGetRequestHeaderInjectsTokenNotSecret(t *testing.T) {
	const secret = "shared-secret"
	c := &Config{Headers: map[string]string{"X-Pg-Token": "PGAUTH:" + secret}}
	h := c.GetRequestHeader()

	got := h.Get("X-Pg-Token")
	if got == "" {
		t.Fatal("expected an auth token to be injected")
	}
	if strings.Contains(got, "PGAUTH:") || strings.Contains(got, secret) {
		t.Fatalf("literal secret leaked on the wire: %q", got)
	}
	// What the client emits must satisfy the server gate.
	if !pgAuthValidate(secret, got, time.Now()) {
		t.Fatalf("server would reject the client's own token: %q", got)
	}
}
