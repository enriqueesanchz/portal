package rendezvous

import (
	"context"
	"crypto/ed25519"
	"sync"
)

// MemStore is an in-process Store, for tests and benchmarks.
type MemStore struct {
	mu    sync.Mutex
	items map[string]memItem
}

type memItem struct {
	v   []byte
	seq int64
}

func (m *MemStore) Put(_ context.Context, priv ed25519.PrivateKey, v []byte, seq int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = map[string]memItem{}
	}
	key := string(priv.Public().(ed25519.PublicKey))
	if old, ok := m.items[key]; !ok || seq >= old.seq {
		m.items[key] = memItem{append([]byte(nil), v...), seq}
	}
	return nil
}

func (m *MemStore) Get(_ context.Context, pub ed25519.PublicKey) ([]byte, int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[string(pub)]
	return it.v, it.seq, ok, nil
}
