package parsers

import (
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

func TestParseINI(t *testing.T) {
	data := "\ufeff# comment\n; also\nglobal = 1\n[default]\nregion = eu-west-1 # inline\naws_access_key_id=placeholder\n" +
		"[Profile Dev]\nregion: \"us-east-1\"\n[remote \"origin\"]\n\turl = git@example.invalid:x.git\n[core]\n\tbare\nnoequals here\n[broken\n = novalue\n"
	f := ParseINI([]byte(data))
	for _, tt := range []struct{ sec, key, want string }{
		{"", "global", "1"}, {"default", "region", "eu-west-1"}, {"DEFAULT", "AWS_ACCESS_KEY_ID", "placeholder"},
		{"profile", "region", "us-east-1"}, {"remote", "url", "git@example.invalid:x.git"}, {"core", "bare", "true"},
	} {
		if v, ok := f.Get(tt.sec, tt.key); !ok || v != tt.want {
			t.Errorf("Get(%q, %q) = %q, %v; want %q", tt.sec, tt.key, v, ok, tt.want)
		}
	}
	if _, ok := f.Get("default", "missing"); ok {
		t.Error("missing key found")
	}
	if got := f.Sections(); !reflect.DeepEqual(got, []string{"", "default", "profile Dev", "remote origin", "core"}) {
		t.Errorf("Sections() = %q", got)
	}
	if e := f.Entries[1]; e.Line != 5 || e.Section != "default" {
		t.Errorf("entry = %+v", e)
	}
	npmrc := ParseINI([]byte("registry=http://registry.example.invalid/\n//registry.example.invalid/:_authToken=${NPM_TOKEN}\nmin-release-age=7\n"))
	if v, _ := npmrc.Get("", "registry"); v != "http://registry.example.invalid/" {
		t.Errorf("npmrc registry = %q", v)
	}
	if _, ok := npmrc.Get("", "//registry.example.invalid/:_authtoken"); !ok {
		t.Error("npmrc auth key not found")
	}
	if v := cleanValue(`'single' # c`); v != "single" {
		t.Errorf("cleanValue = %q", v)
	}
	if v := cleanValue(`"unterminated`); v != `"unterminated` {
		t.Errorf("cleanValue unterminated = %q", v)
	}
}

func TestParseDotenv(t *testing.T) {
	data := "# comment\n\nAPI_KEY=" + "abc" + "\nexport DB_URL=\"x\"\nEMPTY=\nQUOTED_EMPTY=\"\"\nyaml_style: value\n9BAD=1\nnot a line\n spaced = v \n"
	got := ParseDotenv([]byte(data))
	want := []EnvKey{
		{"API_KEY", 3, true}, {"DB_URL", 4, true}, {"EMPTY", 5, false}, {"QUOTED_EMPTY", 6, false},
		{"yaml_style", 7, true}, {"spaced", 10, true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseDotenv =\n%+v\nwant\n%+v", got, want)
	}
}

// TestEnvKeyHasNoValue: a .env value has nowhere to go.
func TestEnvKeyHasNoValue(t *testing.T) {
	typ := reflect.TypeFor[EnvKey]()
	for i := range typ.NumField() {
		if f := typ.Field(i); f.Name != "Name" && f.Type.Kind() == reflect.String {
			t.Errorf("EnvKey.%s could hold a value", f.Name)
		}
	}
}

func TestParsePth(t *testing.T) {
	data := "# a comment\n/opt/lib\n\nimport os\nimport\tsys\n  import os\nimportlib\n" + strings.Repeat("x", 300) + "\n"
	got := ParsePth([]byte(data))
	kinds := []PthKind{PthComment, PthPath, PthBlank, PthImport, PthImport, PthPath, PthPath, PthPath}
	if len(got) != len(kinds) {
		t.Fatalf("got %d lines", len(got))
	}
	for i, k := range kinds {
		if got[i].Kind != k || got[i].Line != i+1 {
			t.Errorf("line %d = %+v, want kind %d", i+1, got[i], k)
		}
	}
	if len(got[7].Text) != 200 {
		t.Errorf("long line not capped: %d", len(got[7].Text))
	}
	if !HasImport(got) || HasImport(ParsePth([]byte("/opt/lib\n"))) {
		t.Error("HasImport")
	}
}

func TestParseYAMLSubset(t *testing.T) {
	data := "# gh hosts\ngithub.com:\n    oauth_token: placeholder\n    user: octo # comment\n    git_protocol: \"https\"\n" +
		"    users:\n        octo:\n            oauth_token: other\nghe.example.invalid:\n  user: 'x'\n- list item\n---\nnovalue\n: emptykey\n"
	got := ParseYAMLSubset([]byte(data))
	want := map[string]string{
		"github.com.oauth_token": "placeholder", "github.com.user": "octo", "github.com.git_protocol": "https",
		"github.com.users.octo.oauth_token": "other", "ghe.example.invalid.user": "x",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseYAMLSubset =\n%v\nwant\n%v", got, want)
	}
}

func TestParseJSONC(t *testing.T) {
	data := "\xEF\xBB\xBF{\n  // line comment\n  \"security.workspace.trust.enabled\": false, /* block */\n" +
		"  \"url\": \"http://example.invalid/*not-a-comment*/\",\n  \"s\": \"a // b\",\n  \"esc\": \"q\\\"//x\",\n" +
		"  \"chat.tools.autoApprove\": true,\n  \"list\": [1, 2,],\n  \"nested\": {\"k\": \"v\",},\n}\n"
	m, err := ParseJSONC([]byte(data))
	if err != nil {
		t.Fatalf("ParseJSONC: %v\n%s", err, StripJSONC([]byte(data)))
	}
	if m["security.workspace.trust.enabled"] != false || m["url"] != "http://example.invalid/*not-a-comment*/" || m["s"] != "a // b" || m["esc"] != `q"//x` {
		t.Errorf("values = %v", m)
	}
	if v, ok := Lookup(m, "nested", "k"); !ok || v != "v" {
		t.Errorf("Lookup nested = %v %v", v, ok)
	}
	if _, ok := Lookup(m, "nested", "missing"); ok {
		t.Error("Lookup missing")
	}
	if _, ok := Lookup(m, "url", "x"); ok {
		t.Error("Lookup through a string")
	}
	if _, err := ParseJSONC([]byte("[1,2]")); !errors.Is(err, ErrNotObject) {
		t.Errorf("array top level = %v", err)
	}
	if _, err := ParseJSONC([]byte("{bad")); err == nil {
		t.Error("bad JSON accepted")
	}
	if got := string(StripJSONC([]byte("{} // trailing"))); got != "{} " {
		t.Errorf("trailing line comment = %q", got)
	}
	if got := string(StripJSONC([]byte("{/* unterminated"))); got != "{" {
		t.Errorf("unterminated block comment = %q", got)
	}
}

func TestParsePlutilJSON(t *testing.T) {
	v, err := ParsePlutilJSON([]byte(`{"Label":"com.example.updater","ProgramArguments":["/tmp/x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if l, ok := Lookup(v, "Label"); !ok || l != "com.example.updater" {
		t.Errorf("Label = %v", l)
	}
	if _, err := ParsePlutilJSON([]byte("not json")); err == nil {
		t.Error("bad input accepted")
	}
}

// ---- SSH keys, generated at test time from random bytes (07 P7) ----

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func randBytes(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// publicBlob builds an SSH public key blob of the given type with random numbers.
func publicBlob(t testing.TB, typ string, bits int) []byte {
	b := sshString([]byte(typ))
	switch typ {
	case "ssh-rsa":
		n := randBytes(t, bits/8)
		n[0] |= 0x80
		b = append(b, sshString([]byte{1, 0, 1})...)
		b = append(b, sshString(append([]byte{0}, n...))...)
	case "ssh-dss":
		p := randBytes(t, bits/8)
		p[0] |= 0x80
		b = append(b, sshString(p)...)
	case "ssh-ed25519":
		b = append(b, sshString(randBytes(t, 32))...)
	default:
		b = append(b, sshString([]byte("nistp256"))...)
	}
	return b
}

// opensshKey builds an openssh-key-v1 file (PEM-armoured) with random content.
func opensshKey(t testing.TB, cipher, kdf, typ string, bits int) []byte {
	b := []byte(opensshMagic)
	b = append(b, sshString([]byte(cipher))...)
	b = append(b, sshString([]byte(kdf))...)
	b = append(b, sshString(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshString(publicBlob(t, typ, bits))...)
	b = append(b, sshString(randBytes(t, 64))...) // "private" section: random, never parsed
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b})
}

func pkcs1(t testing.TB, bits int) []byte {
	n := new(big.Int).SetBytes(randBytes(t, bits/8))
	n.SetBit(n, bits-1, 1)
	der, err := asn1.Marshal(struct {
		V    int
		N, E *big.Int
	}{0, n, big.NewInt(65537)})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pkcs8(t testing.TB, oid asn1.ObjectIdentifier, key []byte) []byte {
	der, err := asn1.Marshal(struct {
		V    int
		Algo struct{ OID asn1.ObjectIdentifier }
		Key  []byte
	}{0, struct{ OID asn1.ObjectIdentifier }{oid}, key})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParsePrivateKey(t *testing.T) {
	ec, err := asn1.Marshal(struct {
		V   int
		Key []byte
	}{1, randBytes(t, 32)})
	if err != nil {
		t.Fatal(err)
	}
	putty := func(enc string) []byte {
		blob := base64.StdEncoding.EncodeToString(publicBlob(t, "ssh-rsa", 2048))
		return []byte("PuTTY-User-Key-File-3: ssh-rsa\r\nEncryption: " + enc + "\r\nComment: test\r\nPublic-Lines: 1\r\n" + blob + "\r\nPrivate-Lines: 1\r\nAAAA\r\n")
	}
	tests := []struct {
		name string
		data []byte
		want KeyInfo
	}{
		{"openssh ed25519 no passphrase", opensshKey(t, "none", "none", "ssh-ed25519", 0), KeyInfo{"openssh", "ed25519", 256, false, 1}},
		{"openssh ed25519 passphrase", opensshKey(t, "aes256-ctr", "bcrypt", "ssh-ed25519", 0), KeyInfo{"openssh", "ed25519", 256, true, 1}},
		{"openssh rsa 2048", opensshKey(t, "none", "none", "ssh-rsa", 2048), KeyInfo{"openssh", "rsa", 2048, false, 1}},
		{"openssh dsa", opensshKey(t, "none", "none", "ssh-dss", 1024), KeyInfo{"openssh", "dsa", 1024, false, 1}},
		{"openssh ecdsa", opensshKey(t, "none", "none", "ecdsa-sha2-nistp256", 0), KeyInfo{"openssh", "ecdsa", 256, false, 1}},
		{"openssh sk", opensshKey(t, "none", "none", "sk-ssh-ed25519@openssh.com", 0), KeyInfo{"openssh", "ed25519-sk", 256, false, 1}},
		{"pkcs1 rsa 3072", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1(t, 3072)}), KeyInfo{"pkcs1", "rsa", 3072, false, 1}},
		{"pkcs1 rsa encrypted", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: randBytes(t, 64)}), KeyInfo{"pkcs1", "rsa", 0, true, 1}},
		{"pkcs1 dsa", pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: pkcs1(t, 1024)}), KeyInfo{"pkcs1", "dsa", 1024, false, 1}},
		{"sec1 ec", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec}), KeyInfo{"sec1", "ecdsa", 256, false, 1}},
		{"pkcs8 rsa", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, oidRSA, pkcs1(t, 2048))}), KeyInfo{"pkcs8", "rsa", 2048, false, 1}},
		{"pkcs8 ed25519", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, oidEd25519, randBytes(t, 34))}), KeyInfo{"pkcs8", "ed25519", 256, false, 1}},
		{"pkcs8 ec", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, oidEC, ec)}), KeyInfo{"pkcs8", "ecdsa", 256, false, 1}},
		{"pkcs8 dsa", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, oidDSA, nil)}), KeyInfo{"pkcs8", "dsa", 0, false, 1}},
		{"pkcs8 garbage", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: randBytes(t, 20)}), KeyInfo{"pkcs8", "unknown", 0, false, 1}},
		{"pkcs8 encrypted", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: randBytes(t, 64)}), KeyInfo{"pkcs8-encrypted", "unknown", 0, true, 1}},
		{"putty unencrypted", putty("none"), KeyInfo{"putty", "rsa", 2048, false, 1}},
		{"putty encrypted", putty("aes256-cbc"), KeyInfo{"putty", "rsa", 2048, true, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePrivateKey(tt.data)
			if err != nil || got != tt.want {
				t.Errorf("ParsePrivateKey = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
	for name, data := range map[string][]byte{
		"public key":   []byte("ssh-ed25519 AAAA test@example"),
		"certificate":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: randBytes(t, 32)}),
		"bad magic":    pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: randBytes(t, 64)}),
		"truncated":    opensshKey(t, "none", "none", "ssh-ed25519", 0)[:60],
		"putty no enc": []byte("PuTTY-User-Key-File-3: ssh-rsa\nComment: x\n"),
		"empty":        nil,
	} {
		if _, err := ParsePrivateKey(data); err == nil {
			t.Errorf("%s: accepted as a private key", name)
		}
	}
}

// TestKeyInfoHasNoKeyMaterial: KeyInfo can't carry key bytes.
func TestKeyInfoHasNoKeyMaterial(t *testing.T) {
	typ := reflect.TypeFor[KeyInfo]()
	allowed := map[string]bool{"Format": true, "Type": true, "Bits": true, "Encrypted": true, "Keys": true}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !allowed[f.Name] || f.Type.Kind() == reflect.Slice {
			t.Errorf("KeyInfo.%s (%s) is not on the allow-list", f.Name, f.Type)
		}
	}
}

func TestKeyHelpers(t *testing.T) {
	if curveBits("999") != 0 || ecBits(0) != 0 || ecBits(48) != 384 || ecBits(66) != 521 {
		t.Error("size helpers")
	}
	if typ, bits := parsePublicBlob(sshString([]byte("ssh-unknown"))); typ != "unknown" || bits != 0 {
		t.Error("unknown blob")
	}
	if typ, _ := parsePublicBlob(sshString([]byte("ssh-rsa"))); typ != "rsa" {
		t.Error("truncated rsa blob")
	}
	if typ, _ := parsePublicBlob(sshString([]byte("ssh-dss"))); typ != "dsa" {
		t.Error("truncated dsa blob")
	}
	if typ, bits := parsePublicBlob(sshString([]byte("sk-ecdsa-sha2-nistp256@openssh.com"))); typ != "ecdsa-sk" || bits != 256 {
		t.Error("sk ecdsa")
	}
	if pemBits("unknown", nil) != 0 || firstIntBits([]byte{1, 2}) != 0 || ecBitsFromRaw([]byte{1}) != 0 || pemBits("ecdsa", []byte{0x30, 0}) != 0 {
		t.Error("pem helpers on garbage")
	}
	// A PKCS#1 key with extra fields still yields its size through the raw walk.
	if bits := firstIntBits(pkcs1(t, 2048)); bits != 2048 {
		t.Errorf("firstIntBits = %d", bits)
	}
}
