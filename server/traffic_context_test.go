package server

import (
	"strings"
	"testing"
)

func TestNormalizeTrafficAuthContext(t *testing.T) {
	valid := "hmac-sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct{ input, want string }{
		{valid, valid},
		{"hmac-sha256:" + strings.Repeat("AB", 32), valid},
		{"anonymous", "anonymous"},
		{"", ""},
		{"Bearer synthetic-token", ""},
		{"Cookie: synthetic-session", ""},
		{"hmac-sha256:" + strings.Repeat("z", 64), ""},
		{"hmac-sha256:" + strings.Repeat("a", 63), ""},
		{"hmac-sha256:" + strings.Repeat("a", 65), ""},
		{" anonymous", ""},
		{strings.Repeat("a", 4096), ""},
	} {
		if got := normalizeTrafficAuthContext(tc.input); got != tc.want {
			t.Errorf("input length=%d got=%q want=%q", len(tc.input), got, tc.want)
		}
	}
}
