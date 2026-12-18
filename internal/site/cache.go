package site

import (
	"crypto/ecdsa"
	"os"
	"sync"
	"time"
)

// Cache reads the leases again only when the directory has changed, or
// MaxAge has passed: a file written in place doesn't change the directory.
// It's safe to use from many goroutines.
type Cache struct {
	Dir     string
	SiteKey *ecdsa.PublicKey
	// MaxAge is how long leases are kept when the directory looks the same.
	MaxAge time.Duration

	mu      sync.Mutex
	read    time.Time
	modTime time.Time
	leases  []Lease
	err     error
}

// Leases are the leases, as Leases returns them.
func (c *Cache) Leases() ([]Lease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(c.Dir)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if c.read.IsZero() || !info.ModTime().Equal(c.modTime) || now.Sub(c.read) >= c.MaxAge {
		c.leases, c.err = Leases(c.Dir, c.SiteKey)
		c.read, c.modTime = now, info.ModTime()
	}
	return c.leases, c.err
}
