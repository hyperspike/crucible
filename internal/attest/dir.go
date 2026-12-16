package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

var machineID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Dir is a directory with the secrets of each accepted machine, in
// <machine ID>.json. They're read each time, so a token can be replaced while
// the server runs. It stands in for the Machine kind.
type Dir string

// Secrets implements Machines.
func (d Dir) Secrets(_ context.Context, machine string) (*Secrets, error) {
	if !machineID.MatchString(machine) {
		return nil, ErrNotAccepted
	}
	raw, err := os.ReadFile(filepath.Join(string(d), machine+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotAccepted
	}
	if err != nil {
		return nil, err
	}
	var s Secrets
	if err := json.Unmarshal(raw, &s); err != nil {
		// Without the error, which could quote the token.
		return nil, fmt.Errorf("%s.json isn't valid", machine)
	}
	if s.JoinToken == "" {
		return nil, fmt.Errorf("%s.json has no joinToken", machine)
	}
	return &s, nil
}
