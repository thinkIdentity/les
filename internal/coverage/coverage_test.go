package coverage

import (
	"cmp"
	"encoding/json"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestCoverageJSONSchema pins the JSON field names (03 §5) and proves the
// manifest carries paths and command lines only.
func TestCoverageJSONSchema(t *testing.T) {
	r := New(false)
	b, err := json.Marshal(r.Manifest())
	if err != nil {
		t.Fatal(err)
	}
	const empty = `{"files_seen":0,"files_content_scanned":0,"bytes_read":0,"skipped":{},"denied":[],"commands":[]}`
	if string(b) != empty {
		t.Errorf("empty manifest JSON =\n%s\nwant\n%s", b, empty)
	}

	r = New(true)
	r.Seen(3)
	r.Read("/h/.npmrc", 120)
	r.Skip("/h/iCloud/x", SkipPlaceholder)
	r.Deny("/h/Desktop", DenyTCC)
	r.Cmd("darwin.fdesetup.status", "/usr/bin/fdesetup status", 0, 41*time.Millisecond, "")
	b, err = json.Marshal(r.Manifest())
	if err != nil {
		t.Fatal(err)
	}
	const full = `{"files_seen":3,"files_content_scanned":1,"bytes_read":120,"skipped":{"placeholder":1},` +
		`"denied":[{"path":"/h/Desktop","reason":"tcc_declined"}],` +
		`"commands":[{"id":"darwin.fdesetup.status","cmd":"/usr/bin/fdesetup status","exit":0,"ms":41}],` +
		`"reads":["/h/.npmrc"]}`
	if string(b) != full {
		t.Errorf("manifest JSON =\n%s\nwant\n%s", b, full)
	}
}

func TestSetIndexed(t *testing.T) {
	r := New(false)
	counts := map[string]int{"dotenv": 2}
	r.SetIndexed(counts)
	counts["dotenv"] = 9
	if m := r.Manifest(); m.Indexed["dotenv"] != 2 {
		t.Errorf("Indexed = %v (must be a copy)", m.Indexed)
	}
}

func TestRecorderNonVerboseKeepsNoReadList(t *testing.T) {
	r := New(false)
	r.Read("/a", 1)
	if m := r.Manifest(); m.Reads != nil || m.FilesContentScanned != 1 {
		t.Errorf("non-verbose manifest = %+v", m)
	}
}

func TestManifestDeterministicAndIsolated(t *testing.T) {
	r := New(true)
	var wg sync.WaitGroup
	for _, p := range []string{"/c", "/a", "/b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Deny(p, DenyPermission)
			r.Read(p, 1)
			r.Skip(p, SkipSizeCap)
			r.Seen(1)
		}()
	}
	wg.Wait()
	m := r.Manifest()
	if !slices.IsSortedFunc(m.Denied, func(a, b Denial) int { return cmp.Compare(a.Path, b.Path) }) || !slices.IsSorted(m.Reads) {
		t.Errorf("manifest not sorted: %+v", m)
	}
	if m.Skipped[SkipSizeCap] != 3 || m.FilesSeen != 3 || m.BytesRead != 3 {
		t.Errorf("counts wrong: %+v", m)
	}
	m.Skipped["x"] = 9
	m.Denied[0].Path = "changed"
	m2 := r.Manifest()
	if _, ok := m2.Skipped["x"]; ok || m2.Denied[0].Path == "changed" {
		t.Error("Manifest() must return a copy")
	}
	want := []Denial{{"/a", DenyPermission}, {"/b", DenyPermission}, {"/c", DenyPermission}}
	if !reflect.DeepEqual(m2.Denied, want) {
		t.Errorf("Denied = %+v", m2.Denied)
	}
}
