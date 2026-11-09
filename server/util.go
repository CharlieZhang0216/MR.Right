package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

type pgxRows = pgx.Rows

var errLLMNotConfigured = errors.New("LLM not configured: set api_key via /api/llm")

func randRead(b []byte) (int, error) { return rand.Read(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
