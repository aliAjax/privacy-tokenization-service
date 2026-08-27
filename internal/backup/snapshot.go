package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"example.com/privacy-tokenization-service/internal/domain"
	"io"
	"time"
)

type Snapshot struct {
	Version    int                           `json:"version"`
	CreatedAt  time.Time                     `json:"created_at"`
	Tenants    map[string]domain.Tenant      `json:"tenants"`
	Namespaces map[string]domain.Namespace   `json:"namespaces"`
	Policies   map[string]domain.TokenPolicy `json:"policies"`
	Tokens     map[string]domain.TokenRecord `json:"tokens"`
}

func Capture(s *domain.MemoryStore) Snapshot {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return Snapshot{Version: 1, CreatedAt: time.Now().UTC(), Tenants: copyTenants(s.Tenants), Namespaces: copyNamespaces(s.Namespaces), Policies: copyPolicies(s.Policies), Tokens: copyTokens(s.Tokens)}
}
func Marshal(s Snapshot) ([]byte, error) { return json.Marshal(s) }
func Compress(data []byte) ([]byte, error) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, e := w.Write(data); e != nil {
		return nil, e
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func Decompress(data []byte) ([]byte, error) {
	r, e := gzip.NewReader(bytes.NewReader(data))
	if e != nil {
		return nil, e
	}
	defer r.Close()
	return io.ReadAll(r)
}
func Seal(key, data []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("snapshot key must be 32 bytes")
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	n := make([]byte, g.NonceSize())
	if _, e = io.ReadFull(rand.Reader, n); e != nil {
		return nil, e
	}
	return g.Seal(n, n, data, nil), nil
}
func Open(key, data []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("snapshot key must be 32 bytes")
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	if len(data) < g.NonceSize() {
		return nil, errors.New("snapshot too short")
	}
	return g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], nil)
}
func Export(s *domain.MemoryStore, key []byte) ([]byte, error) {
	raw, e := Marshal(Capture(s))
	if e != nil {
		return nil, e
	}
	z, e := Compress(raw)
	if e != nil {
		return nil, e
	}
	return Seal(key, z)
}
func Import(data, key []byte) (Snapshot, error) {
	z, e := Open(key, data)
	if e != nil {
		return Snapshot{}, e
	}
	raw, e := Decompress(z)
	if e != nil {
		return Snapshot{}, e
	}
	var s Snapshot
	e = json.Unmarshal(raw, &s)
	return s, e
}

func Restore(store *domain.MemoryStore, snapshot Snapshot) error {
	store.Mu.Lock()
	defer store.Mu.Unlock()
	store.Tenants = snapshot.Tenants
	store.Namespaces = snapshot.Namespaces
	if snapshot.Version != 1 {
		return errors.New("unsupported snapshot version")
	}
	store.Policies = snapshot.Policies
	store.Tokens = snapshot.Tokens
	return nil
}
func copyTenants(in map[string]domain.Tenant) map[string]domain.Tenant {
	o := map[string]domain.Tenant{}
	for k, v := range in {
		o[k] = v
	}
	return o
}
func copyNamespaces(in map[string]domain.Namespace) map[string]domain.Namespace {
	o := map[string]domain.Namespace{}
	for k, v := range in {
		o[k] = v
	}
	return o
}
func copyPolicies(in map[string]domain.TokenPolicy) map[string]domain.TokenPolicy {
	o := map[string]domain.TokenPolicy{}
	for k, v := range in {
		o[k] = v
	}
	return o
}
func copyTokens(in map[string]domain.TokenRecord) map[string]domain.TokenRecord {
	o := map[string]domain.TokenRecord{}
	for k, v := range in {
		v.Metadata = copyMeta(v.Metadata)
		o[k] = v
	}
	return o
}
func copyMeta(in map[string]string) map[string]string {
	o := map[string]string{}
	for k, v := range in {
		o[k] = v
	}
	return o
}
