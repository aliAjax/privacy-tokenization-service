package crypto

import "testing"

func TestLuhn(t *testing.T) {
	v, e := FormatToken([]byte("01234567890123456789012345678901"), "cards", "4111111111111111", true)
	if e != nil {
		t.Fatal(e)
	}
	if len(v) != 16 || !LuhnValid(v) {
		t.Fatalf("invalid token %q", v)
	}
}
func TestEncrypt(t *testing.T) {
	k := []byte("01234567890123456789012345678901")
	c, e := Encrypt(k, "sensitive")
	if e != nil {
		t.Fatal(e)
	}
	v, e := Decrypt(k, c)
	if e != nil || v != "sensitive" {
		t.Fatal("roundtrip failed")
	}
}
func FuzzLuhn(f *testing.F) {
	f.Add("4111111111111111")
	f.Fuzz(func(t *testing.T, v string) { _ = LuhnValid(v) })
}
func BenchmarkHMAC(b *testing.B) {
	k := make([]byte, 32)
	for i := 0; i < b.N; i++ {
		_ = HMAC(k, "value")
	}
}
