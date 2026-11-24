package server

import (
	"crypto/subtle"
	"fmt"
	"net/http"
)

// validateInternalCredentials prevents an unsafe compatibility fallback from
// making a runner credential valid for independently recorded traffic.
func validateInternalCredentials(cfg Config) error {
	if cfg.InternalToken == "" {
		return fmt.Errorf("MRRIGHT_INTERNAL_TOKEN must not be empty")
	}
	if len(cfg.EgressToken) < 32 {
		return fmt.Errorf("MRRIGHT_EGRESS_TOKEN must be a separate secret of at least 32 characters")
	}
	if subtle.ConstantTimeCompare([]byte(cfg.InternalToken), []byte(cfg.EgressToken)) == 1 {
		return fmt.Errorf("runner and egress credentials must be different")
	}
	return nil
}

func requireInternalToken(expected string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provided := r.Header.Get("X-Internal-Token")
		if expected == "" || provided == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) != 1 {
			writeErr(w, http.StatusForbidden, "bad internal token")
			return
		}
		next(w, r)
	}
}
