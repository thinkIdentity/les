package parsers

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const installHistory = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>date</key>
		<date>2026-10-01T09:15:00Z</date>
		<key>displayName</key>
		<string>macOS 27.1</string>
		<key>packageIdentifiers</key>
		<array><string>com.apple.pkg.x</string></array>
		<key>processName</key>
		<string>softwareupdated</string>
		<key>flag</key><true/>
		<key>n</key><integer>42</integer>
		<key>r</key><real>1.5</real>
		<key>d</key><data>aGk=</data>
	</dict>
</array>
</plist>`

func TestParsePlistXML(t *testing.T) {
	v, err := ParsePlistXML([]byte(installHistory))
	if err != nil {
		t.Fatal(err)
	}
	items := v.([]any)
	m := items[0].(map[string]any)
	if m["displayName"] != "macOS 27.1" || m["processName"] != "softwareupdated" || m["flag"] != true ||
		m["n"] != int64(42) || m["r"] != 1.5 || string(m["d"].([]byte)) != "hi" {
		t.Errorf("decoded %#v", m)
	}
	if d := m["date"].(time.Time); !d.Equal(time.Date(2026, 10, 1, 9, 15, 0, 0, time.UTC)) {
		t.Errorf("date = %v", d)
	}
	if _, err := ParsePlistXML([]byte("bplist00\x00\x01")); !errors.Is(err, ErrBinaryPlist) {
		t.Errorf("binary plist: %v", err)
	}
	for _, bad := range []string{"", "<plist><dict><key>a</key>", "<plist><integer>x</integer></plist>", "<plist><foo/></plist>",
		"<plist>" + strings.Repeat("<array>", 100) + strings.Repeat("</array>", 100) + "</plist>"} {
		if _, err := ParsePlistXML([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad[:min(len(bad), 40)])
		}
	}
}

// TestPlistNoExternalEntities: a plist can't make the parser read files.
func TestPlistNoExternalEntities(t *testing.T) {
	x := `<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e SYSTEM "file:///etc/passwd">]><plist><string>&e;</string></plist>`
	v, _ := ParsePlistXML([]byte(x))
	if s, _ := v.(string); strings.Contains(s, "root:") {
		t.Fatal("external entity resolved")
	}
}

func FuzzPlistXML(f *testing.F) {
	f.Add([]byte(installHistory))
	f.Add([]byte("<plist><dict><key>a</key><array><true/></array></dict></plist>"))
	f.Fuzz(func(t *testing.T, data []byte) { ParsePlistXML(data) })
}
