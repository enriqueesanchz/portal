//go:build realdht

package dht

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// TestRealDHT runs against the public Mainline DHT; it needs internet
// access: go test -tags realdht -run Real -v ./internal/dht
func TestRealDHT(t *testing.T) {
	put, _ := NewClient(DefaultBootstrap)
	get, _ := NewClient(DefaultBootstrap)
	pub, priv, _ := ed25519.GenerateKey(nil)
	for _, step := range []func() error{
		func() error { return put.Put(t.Context(), priv, []byte("hello"), 1) },
		func() error { _, _, _, err := get.Get(t.Context(), pub); return err },
		func() error { _, _, _, err := get.Get(t.Context(), pub); return err }, // cached
	} {
		start := time.Now()
		err := step()
		t.Logf("%v err=%v", time.Since(start), err)
	}
}
