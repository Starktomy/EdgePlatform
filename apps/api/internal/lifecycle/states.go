// Package lifecycle validates state edges. The caller checks authorization,
// idempotency, preconditions and the persisted version within a transaction.
package lifecycle

import (
	_ "embed"
	"encoding/json"
	"slices"
)

//go:embed states.json
var specification []byte
var graph map[string]map[string][]string

func init() {
	if err := json.Unmarshal(specification, &graph); err != nil {
		panic(err)
	}
}

// Allowed treats an empty from state as insertion. Replay is handled before this check.
func Allowed(table, from, to string) bool {
	return to != "" && slices.Contains(graph[table][from], to)
}
