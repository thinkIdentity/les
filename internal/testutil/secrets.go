package testutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash/crc32"
)

// Fake secrets are generated from random bytes when a test or mkhome runs,
// never stored in the repository (07 P7). They have the shape of real
// tokens, so the scanner finds them, but grant access to nothing.

const (
	csAlnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	csB64   = csAlnum + "+/"
	csB32   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	csDigit = "0123456789"
)

func randFrom(cs string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = cs[int(b[i])%len(cs)]
	}
	return string(b)
}

// FakeKinds lists the token kinds FakeSecret can generate.
var FakeKinds = []string{"aws-key-id", "aws-secret-key", "github", "npm", "openai", "slack-bot", "stripe", "anthropic"}

// FakeSecret returns a newly generated, secret-shaped string of the given kind.
func FakeSecret(kind string) string {
	switch kind {
	case "aws-key-id":
		return "AKIA" + randFrom(csB32, 16)
	case "aws-secret-key":
		return randFrom(csB64, 40)
	case "github":
		body := randFrom(csAlnum, 30)
		sum := crc32.ChecksumIEEE([]byte(body))
		var enc [6]byte
		for i := 5; i >= 0; i-- {
			enc[i] = csAlnum[sum%62]
			sum /= 62
		}
		return "ghp_" + body + string(enc[:])
	case "npm":
		return "npm_" + randFrom(csAlnum, 36)
	case "openai":
		return "sk-proj-" + randFrom(csAlnum+"_-", 120)
	case "slack-bot":
		return "xoxb-" + randFrom(csDigit, 11) + "-" + randFrom(csDigit, 12) + "-" + randFrom(csAlnum, 24)
	case "stripe":
		return "sk_live_" + randFrom(csAlnum, 32)
	case "anthropic":
		return "sk-ant-api03-" + randFrom(csAlnum+"_-", 93) + "AA"
	}
	panic(fmt.Sprintf("testutil.FakeSecret: unknown kind %q", kind))
}

func sshString(b *bytes.Buffer, s []byte) {
	_ = binary.Write(b, binary.BigEndian, uint32(len(s)))
	b.Write(s)
}

// OpenSSHKey writes a new private key in the openssh-key-v1 format. An
// "ed25519" key is a real key from crypto/ed25519; an "rsa" or "dsa" key
// has a random public value of the given size and random private bytes,
// which is enough for header-only checks. With encrypted set, the file names
// aes256-ctr and bcrypt and the private section is random bytes: detection
// never decrypts, so no real encryption is needed (09 C.2).
func OpenSSHKey(keyType string, bits int, encrypted bool) []byte {
	var pubBlob, priv bytes.Buffer
	check := make([]byte, 4)
	_, _ = rand.Read(check)
	switch keyType {
	case "ed25519":
		pub, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		sshString(&pubBlob, []byte("ssh-ed25519"))
		sshString(&pubBlob, pub)
		priv.Write(check)
		priv.Write(check)
		sshString(&priv, []byte("ssh-ed25519"))
		sshString(&priv, pub)
		sshString(&priv, sk)
	case "rsa", "dsa":
		n := make([]byte, bits/8)
		_, _ = rand.Read(n)
		n[0] |= 0x80
		if keyType == "rsa" {
			sshString(&pubBlob, []byte("ssh-rsa"))
			sshString(&pubBlob, []byte{1, 0, 1})
			sshString(&pubBlob, append([]byte{0}, n...))
		} else {
			sshString(&pubBlob, []byte("ssh-dss"))
			sshString(&pubBlob, append([]byte{0}, n...))
		}
		priv.Write(check)
		priv.Write(check)
		filler := make([]byte, bits/4)
		_, _ = rand.Read(filler)
		sshString(&priv, filler)
	default:
		panic(fmt.Sprintf("testutil.OpenSSHKey: unknown key type %q", keyType))
	}
	sshString(&priv, []byte("test@les.invalid"))
	for i := byte(1); priv.Len()%16 != 0; i++ {
		priv.WriteByte(i)
	}

	cipher, kdf, kdfOpts := "none", "none", []byte{}
	privSection := priv.Bytes()
	if encrypted {
		cipher, kdf = "aes256-ctr", "bcrypt"
		var o bytes.Buffer
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		sshString(&o, salt)
		_ = binary.Write(&o, binary.BigEndian, uint32(16))
		kdfOpts = o.Bytes()
		privSection = make([]byte, len(privSection))
		_, _ = rand.Read(privSection)
	}
	var out bytes.Buffer
	out.WriteString("openssh-key-v1\x00")
	sshString(&out, []byte(cipher))
	sshString(&out, []byte(kdf))
	sshString(&out, kdfOpts)
	_ = binary.Write(&out, binary.BigEndian, uint32(1))
	sshString(&out, pubBlob.Bytes())
	sshString(&out, privSection)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: out.Bytes()})
}
