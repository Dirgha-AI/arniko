package main

import (
	"encoding/gob"
	"fmt"
	"os"
)

type state struct {
	LastApplied uint64
}

// Load reads the state file this process writes at shutdown. The file is not
// reachable from a request.
func Load() (state, error) {
	var s state
	f, err := os.Open("/var/lib/queue/state.gob")
	if err != nil {
		return s, err
	}
	defer f.Close()
	if err := gob.NewDecoder(f).Decode(&s); err != nil {
		return s, fmt.Errorf("state file: %w", err)
	}
	return s, nil
}
