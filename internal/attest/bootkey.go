package attest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

const (
	bootKeyInfo  = "crucible attest v1 boot key"
	bootKeyLabel = "crucible boot key id\n"
	bootKeySize  = 32
)

var bootKeyID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// BootKeys is a Machines that keeps the keys some nodes need to open their
// /var. A node makes its own, and gives it to every server it has.
type BootKeys interface {
	// GiveBootKey keeps a key, and returns once it would survive a power cut.
	// The ones it has already stay.
	GiveBootKey(ctx context.Context, machine Identity, id string, key []byte) error
	// BootKey returns a key that the machine gave before.
	BootKey(ctx context.Context, machine Identity, id string) ([]byte, error)
}

// BootKeyID tells a machine's boot keys apart, and gives nothing of them away.
func BootKeyID(key []byte) string {
	sum := sha256.Sum256(append([]byte(bootKeyLabel), key...))
	return hex.EncodeToString(sum[:8])
}

func bootKeys(ctx context.Context, keys BootKeys, session *session, req *finishRequest, out *Secrets) error {
	if len(req.GiveBootKey) > 0 {
		gcm, err := session.cipher(transcript(session.begin, session.answer), bootKeyInfo)
		if err != nil {
			return err
		}
		key, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), req.GiveBootKey, nil)
		if err != nil || len(key) != bootKeySize {
			return errors.New("the boot key it gives isn't one, or is from another session")
		}
		if err := keys.GiveBootKey(ctx, session.machine, BootKeyID(key), key); err != nil {
			return fmt.Errorf("keep its boot key: %w", err)
		}
	}
	if slices.Contains(req.Want, WantBootKey) {
		key, err := keys.BootKey(ctx, session.machine, req.BootKeyID)
		if err != nil {
			return err
		}
		out.BootKey = key
	}
	return nil
}
