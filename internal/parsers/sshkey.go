package parsers

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
)

// KeyInfo describes a private key file without any key material. It has no
// []byte or string field that could hold key bytes (TestKeyInfoHasNoKeyMaterial).
type KeyInfo struct {
	Format    string // "openssh", "pkcs1", "pkcs8", "pkcs8-encrypted", "sec1", "putty"
	Type      string // "rsa", "ed25519", "ecdsa", "dsa", "ed25519-sk", "ecdsa-sk", "unknown"
	Bits      int    // key size where it can be read without decrypting; 0 = unknown
	Encrypted bool   // protected by a passphrase
	Keys      int    // number of keys in the file (OpenSSH can hold several)
}

// ErrNotKey means the data is not a recognised private key.
var ErrNotKey = errors.New("not a recognised private key")

// ParsePrivateKey reads a private key file's header (09 C.2, SEC-08). It
// never decrypts: OpenSSH keys keep the public key and the cipher name
// unencrypted, PEM keys mark encryption in their headers, PuTTY keys in an
// "Encryption:" line. Only the public part is parsed for type and size.
//
// crypto/x509 is deliberately not used: it links the net package.
func ParsePrivateKey(data []byte) (KeyInfo, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("PuTTY-User-Key-File-")) {
		return parsePutty(data)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return KeyInfo{}, ErrNotKey
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		return parseOpenSSH(block.Bytes)
	case "RSA PRIVATE KEY", "DSA PRIVATE KEY", "EC PRIVATE KEY":
		k := KeyInfo{Format: "pkcs1", Keys: 1, Encrypted: strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")}
		k.Type = map[string]string{"RSA PRIVATE KEY": "rsa", "DSA PRIVATE KEY": "dsa", "EC PRIVATE KEY": "ecdsa"}[block.Type]
		if k.Type == "ecdsa" {
			k.Format = "sec1"
		}
		if !k.Encrypted {
			k.Bits = pemBits(k.Type, block.Bytes)
		}
		return k, nil
	case "PRIVATE KEY":
		return parsePKCS8(block.Bytes), nil
	case "ENCRYPTED PRIVATE KEY":
		return KeyInfo{Format: "pkcs8-encrypted", Type: "unknown", Encrypted: true, Keys: 1}, nil
	}
	return KeyInfo{}, ErrNotKey
}

// sshReader reads SSH wire-format fields with bounds checks; any overrun
// sets err and returns zero values, so malformed input can't panic.
type sshReader struct {
	b   []byte
	err error
}

func (r *sshReader) uint32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = ErrNotKey
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *sshReader) bytes() []byte {
	n := r.uint32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.err = ErrNotKey
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

const opensshMagic = "openssh-key-v1\x00"

func parseOpenSSH(b []byte) (KeyInfo, error) {
	if !bytes.HasPrefix(b, []byte(opensshMagic)) {
		return KeyInfo{}, ErrNotKey
	}
	r := &sshReader{b: b[len(opensshMagic):]}
	cipher := string(r.bytes())
	kdf := string(r.bytes())
	r.bytes() // kdf options
	n := r.uint32()
	pub := r.bytes()
	if r.err != nil || n == 0 || n > 64 {
		return KeyInfo{}, ErrNotKey
	}
	typ, bits := parsePublicBlob(pub)
	return KeyInfo{Format: "openssh", Type: typ, Bits: bits, Encrypted: cipher != "none" || kdf != "none", Keys: int(n)}, nil
}

// parsePublicBlob returns the type and size from an SSH public key blob.
func parsePublicBlob(pub []byte) (string, int) {
	r := &sshReader{b: pub}
	switch name := string(r.bytes()); {
	case name == "ssh-rsa":
		r.bytes() // e
		if n := r.bytes(); r.err == nil {
			return "rsa", new(big.Int).SetBytes(n).BitLen()
		}
		return "rsa", 0
	case name == "ssh-dss":
		if p := r.bytes(); r.err == nil {
			return "dsa", new(big.Int).SetBytes(p).BitLen()
		}
		return "dsa", 0
	case name == "ssh-ed25519":
		return "ed25519", 256
	case name == "sk-ssh-ed25519@openssh.com":
		return "ed25519-sk", 256
	case strings.HasPrefix(name, "ecdsa-sha2-nistp"):
		return "ecdsa", curveBits(strings.TrimPrefix(name, "ecdsa-sha2-nistp"))
	case strings.HasPrefix(name, "sk-ecdsa-sha2-nistp"):
		return "ecdsa-sk", curveBits(strings.TrimSuffix(strings.TrimPrefix(name, "sk-ecdsa-sha2-nistp"), "@openssh.com"))
	}
	return "unknown", 0
}

func curveBits(s string) int {
	return map[string]int{"256": 256, "384": 384, "521": 521}[s]
}

// pemBits reads the size of an unencrypted PKCS#1 RSA or DSA key (the first
// integer after the version is the modulus or the prime p), or estimates an
// EC key's size from its private scalar length.
func pemBits(typ string, der []byte) int {
	switch typ {
	case "rsa", "dsa":
		var k struct {
			Version int
			First   *big.Int
			Rest    asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.UnmarshalWithParams(der, &k, ""); err != nil || k.First == nil {
			// Unmarshal is strict about trailing fields; fall back to a raw walk.
			return firstIntBits(der)
		}
		return k.First.BitLen()
	case "ecdsa":
		var k struct {
			Version int
			Key     []byte
		}
		if _, err := asn1.Unmarshal(der, &k); err != nil {
			return ecBitsFromRaw(der)
		}
		return ecBits(len(k.Key))
	}
	return 0
}

// firstIntBits walks a DER SEQUENCE and returns the bit length of its second
// INTEGER (after the version), tolerating any number of following fields.
func firstIntBits(der []byte) int {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil || !seq.IsCompound {
		return 0
	}
	rest := seq.Bytes
	for i := 0; i < 2 && len(rest) > 0; i++ {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return 0
		}
		if i == 1 && v.Tag == asn1.TagInteger {
			return new(big.Int).SetBytes(bytes.TrimLeft(v.Bytes, "\x00")).BitLen()
		}
	}
	return 0
}

func ecBitsFromRaw(der []byte) int {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return 0
	}
	rest := seq.Bytes
	for i := 0; i < 2 && len(rest) > 0; i++ {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return 0
		}
		if i == 1 && v.Tag == asn1.TagOctetString {
			return ecBits(len(v.Bytes))
		}
	}
	return 0
}

func ecBits(n int) int {
	switch {
	case n == 0:
		return 0
	case n <= 32:
		return 256
	case n <= 48:
		return 384
	}
	return 521
}

var (
	oidRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidEC      = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidDSA     = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// parsePKCS8 reads an unencrypted PKCS#8 key's algorithm and size.
func parsePKCS8(der []byte) KeyInfo {
	k := KeyInfo{Format: "pkcs8", Type: "unknown", Keys: 1}
	var p struct {
		Version int
		Algo    struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key []byte
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return k
	}
	switch {
	case p.Algo.OID.Equal(oidRSA):
		k.Type, k.Bits = "rsa", firstIntBits(p.Key)
	case p.Algo.OID.Equal(oidDSA):
		k.Type = "dsa"
	case p.Algo.OID.Equal(oidEC):
		k.Type, k.Bits = "ecdsa", pemBits("ecdsa", p.Key)
	case p.Algo.OID.Equal(oidEd25519):
		k.Type, k.Bits = "ed25519", 256
	}
	return k
}

// parsePutty reads a PuTTY .ppk header: key type, "Encryption:" and the
// unencrypted public key lines.
func parsePutty(data []byte) (KeyInfo, error) {
	k := KeyInfo{Format: "putty", Type: "unknown", Keys: 1}
	var pub strings.Builder
	publicLines := 0
	sawEncryption := false
	forLines(data, func(_ int, s string) {
		s = strings.TrimRight(s, "\r")
		if publicLines > 0 {
			pub.WriteString(strings.TrimSpace(s))
			publicLines--
			return
		}
		key, val, ok := strings.Cut(s, ":")
		if !ok {
			return
		}
		val = strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(key, "PuTTY-User-Key-File-"):
			k.Type = map[string]string{"ssh-rsa": "rsa", "ssh-ed25519": "ed25519", "ssh-dss": "dsa"}[val]
			if strings.HasPrefix(val, "ecdsa-sha2-") {
				k.Type = "ecdsa"
			}
			if k.Type == "" {
				k.Type = "unknown"
			}
		case key == "Encryption":
			sawEncryption = true
			k.Encrypted = val != "none"
		case key == "Public-Lines":
			for _, c := range val {
				if c < '0' || c > '9' {
					return
				}
			}
			if n := len(val); n > 0 && n < 4 {
				publicLines = int(val[0] - '0')
				if n > 1 {
					publicLines = 0
					for _, c := range val {
						publicLines = publicLines*10 + int(c-'0')
					}
				}
			}
		}
	})
	if !sawEncryption {
		return KeyInfo{}, ErrNotKey
	}
	if blob, err := base64.StdEncoding.DecodeString(pub.String()); err == nil {
		if typ, bits := parsePublicBlob(blob); typ != "unknown" {
			k.Type, k.Bits = typ, bits
		}
	}
	return k, nil
}
