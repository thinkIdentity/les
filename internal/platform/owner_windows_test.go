package platform

import (
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkOwnerOnly reads the access list back and checks the property that
// matters: inheritance from the parent folder is off, and every entry that
// allows access is for the current user. (Windows may store one icacls grant
// as more than one entry, so the count alone is not the test.) Every entry is
// logged, so a CI failure shows exactly what Windows stored.
func checkOwnerOnly(t *testing.T, path string, _ bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl == nil {
		t.Fatalf("%s: no access list at all (that would mean everyone has access)", path)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	allowedForUser := 0
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		name := sid.String()
		if acct, dom, _, err := sid.LookupAccount(""); err == nil {
			name += " (" + dom + `\` + acct + ")"
		}
		lines = append(lines, fmt.Sprintf("  #%d type=%d flags=0x%02x mask=0x%08x sid=%s", i, ace.Header.AceType, ace.Header.AceFlags, ace.Mask, name))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue // a deny entry cannot widen access
		}
		if sid.Equals(user.User.Sid) {
			allowedForUser++
		} else {
			t.Errorf("%s: entry #%d allows access for %s, not only the current user", path, i, name)
		}
	}
	t.Logf("%s access list (%d entries):\n%s", path, dacl.AceCount, strings.Join(lines, "\n"))
	if allowedForUser == 0 {
		t.Errorf("%s: the current user has no access entry", path)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s: inheritance from the parent folder is still on", path)
	}
}
