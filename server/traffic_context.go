package server

import (
	"encoding/hex"
	"strings"
)

// normalizeTrafficAuthContext accepts only the egress fingerprint format. An
// invalid or absent context remains unknown; it must not become an identity or
// erase otherwise useful traffic. The digest represents headers, not an account.
func normalizeTrafficAuthContext(value string) string {
	if value == "anonymous" {
		return value
	}
	const prefix = "hmac-sha256:"
	if len(value) != len(prefix)+64 || !strings.HasPrefix(value, prefix) {
		return ""
	}
	if _, err := hex.DecodeString(value[len(prefix):]); err != nil {
		return ""
	}
	return prefix + strings.ToLower(value[len(prefix):])
}
