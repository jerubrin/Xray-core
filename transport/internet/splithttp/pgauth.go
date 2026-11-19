package splithttp

// Boost VPN per-request auth (pgauth) — a fork-local gate that stops stock
// third-party clients (v2rayNG, nekoray, …) from using an extracted config
// even when they hold valid REALITY keys and the VLESS UUID.
//
// Mechanism: an operator marks one entry of the XHTTP `headers` map with the
// value "PGAUTH:<shared-secret>". The literal secret is NEVER put on the wire.
// Instead the client sends a rotating HMAC token in that header on every
// request, and the server rejects (404, indistinguishable from a normal miss)
// any request whose token is absent or wrong. A stock client can only replay
// the static configured value, so it cannot produce the time-based token and
// is refused. The token travels inside the REALITY-TLS tunnel, so it is not
// visible on the wire and adds no DPI signature.
//
// This is obfuscation-grade, not unbreakable: the secret still ships in the
// client binary and can be recovered by reversing it. It raises the bar from
// "paste a config" to "reverse the native core and reimplement the scheme".

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

const (
	// pgAuthSentinel prefixes a header VALUE in the transport `headers` map to
	// mark it as a shared auth secret rather than a literal header to transmit.
	pgAuthSentinel = "PGAUTH:"
	// pgAuthWindow is the token rotation period. The server also accepts the two
	// adjacent buckets, tolerating roughly ±pgAuthWindow of client/server clock
	// skew.
	pgAuthWindow = 30 * time.Second
	// pgAuthTokenLen bounds the emitted token length (base64url chars).
	pgAuthTokenLen = 32
)

// pgAuthConfig extracts the auth header name and shared secret from a transport
// `headers` map. ok is false when no PGAUTH entry is present, in which case the
// gate is disabled (backward compatible with plain configs).
func pgAuthConfig(headers map[string]string) (headerKey, secret string, ok bool) {
	for k, v := range headers {
		if strings.HasPrefix(v, pgAuthSentinel) {
			return k, strings.TrimPrefix(v, pgAuthSentinel), true
		}
	}
	return "", "", false
}

func pgAuthBucket(now time.Time) int64 {
	return now.UnixNano() / int64(pgAuthWindow)
}

// pgAuthToken derives the token for a given time bucket.
func pgAuthToken(secret string, bucket int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(bucket, 10)))
	tok := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if len(tok) > pgAuthTokenLen {
		tok = tok[:pgAuthTokenLen]
	}
	return tok
}

// pgAuthCurrentToken derives the token the client should send right now.
func pgAuthCurrentToken(secret string) string {
	return pgAuthToken(secret, pgAuthBucket(time.Now()))
}

// pgAuthValidate reports whether presented matches the expected token for the
// current bucket or an adjacent one. Comparison is constant-time; an empty
// presented token is always rejected.
func pgAuthValidate(secret, presented string, now time.Time) bool {
	if presented == "" {
		return false
	}
	bucket := pgAuthBucket(now)
	for _, b := range [3]int64{bucket, bucket - 1, bucket + 1} {
		want := pgAuthToken(secret, b)
		if subtle.ConstantTimeCompare([]byte(presented), []byte(want)) == 1 {
			return true
		}
	}
	return false
}
