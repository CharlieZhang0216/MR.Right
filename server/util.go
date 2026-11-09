package server

import (
	"crypto/rand"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

type pgxRows = pgx.Rows

func randRead(b []byte) (int, error) { return rand.Read(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
