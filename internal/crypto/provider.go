package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync"
)

type KeyProvider interface {
	Current(keyID string) (version int, material []byte, err error)
	Get(keyID string, version int) ([]byte, error)
	Rotate(keyID string) (int, error)
	Retire(keyID string, version int) error
}

var (
	ErrNoActiveKey       = errors.New("key unavailable")
	ErrKeyVersionMissing = errors.New("key version unavailable")
	ErrKeyRetired        = errors.New("key version retired")
)

type KeyLookupError struct {
	KeyID     string
	Version   int
	Operation string
	Retryable bool
	Err       error
}

func (e *KeyLookupError) Error() string {
	return fmt.Sprintf("%s key %s version %d: %v", e.Operation, e.KeyID, e.Version, e.Err)
}
func (e *KeyLookupError) Unwrap() error { return e.Err }

type MemoryKeyProvider struct {
	Mu   sync.RWMutex
	keys map[string][]keyEntry
}
type keyEntry struct {
	version  int
	material []byte
	active   bool
}

func NewMemoryKeyProvider() *MemoryKeyProvider {
	return &MemoryKeyProvider{keys: map[string][]keyEntry{}}
}
func (p *MemoryKeyProvider) Current(id string) (int, []byte, error) {
	p.Mu.RLock()
	defer p.Mu.RUnlock()
	a := p.keys[id]
	for i := len(a) - 1; i >= 0; i-- {
		if a[i].active {
			return a[i].version, append([]byte(nil), a[i].material...), nil
		}
	}
	cause := errors.New(ErrNoActiveKey.Error())
	return 0, nil, &KeyLookupError{
		KeyID: id, Operation: "current",
		Retryable: false, Err: cause,
	}
}
func (p *MemoryKeyProvider) Get(id string, v int) ([]byte, error) {
	p.Mu.RLock()
	defer p.Mu.RUnlock()
	for _, k := range p.keys[id] {
		if k.version == v {
			if !k.active {
				cause := errors.New(ErrKeyRetired.Error())
				return nil, &KeyLookupError{
					KeyID: id, Version: v, Operation: "get",
					Retryable: true, Err: cause,
				}
			}
			return append([]byte(nil), k.material...), nil
		}
	}
	cause := errors.New(ErrKeyVersionMissing.Error())
	return nil, &KeyLookupError{
		KeyID: id, Version: v, Operation: "get",
		Retryable: true, Err: cause,
	}
}
func (p *MemoryKeyProvider) Rotate(id string) (int, error) {
	p.Mu.Lock()
	defer p.Mu.Unlock()
	n := len(p.keys[id]) + 1
	b := make([]byte, 32)
	if _, e := io.ReadFull(rand.Reader, b); e != nil {
		return 0, e
	}
	p.keys[id] = append(p.keys[id], keyEntry{n, b, true})
	return n, nil
}
func (p *MemoryKeyProvider) Retire(id string, v int) error {
	p.Mu.Lock()
	defer p.Mu.Unlock()
	for i := range p.keys[id] {
		if p.keys[id][i].version == v {
			p.keys[id][i].active = false
			return nil
		}
	}
	return &KeyLookupError{KeyID: id, Version: v, Operation: "retire", Retryable: true, Err: ErrKeyVersionMissing}
}
func (p *MemoryKeyProvider) Ensure(id string) error {
	p.Mu.RLock()
	n := len(p.keys[id])
	p.Mu.RUnlock()
	if n == 0 {
		_, e := p.Rotate(id)
		return e
	}
	return nil
}

func Encrypt(key []byte, plaintext string) (string, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return "", e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return "", e
	}
	nonce := make([]byte, g.NonceSize())
	if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
		return "", e
	}
	out := g.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(out), nil
}
func Decrypt(key []byte, encoded string) (string, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return "", e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return "", e
	}
	b, e := base64.RawURLEncoding.DecodeString(encoded)
	if e != nil {
		return "", e
	}
	if len(b) < g.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	n := b[:g.NonceSize()]
	p, e := g.Open(nil, n, b[g.NonceSize():], nil)
	if e != nil {
		return "", errors.New("decrypt failed")
	}
	return string(p), nil
}
func HMAC(key []byte, value string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func Derive(key []byte, domain, value string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write([]byte(value))
	return h.Sum(nil)
}
func KeyID(prefix string, version int) string { return fmt.Sprintf("%s-v%d", prefix, version) }
