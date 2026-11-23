// Command mkhome writes a generated fake home folder for demos and manual
// tests (never shipped):
//
//	go run ./internal/tools/mkhome -persona dev-messy -out "$TMPDIR/les-home"
//	./bin/les --home "$TMPDIR/les-home" --out "$TMPDIR/les-reports"
//
// Personas: clean, dev-messy, compromised. The folder must not exist or be
// empty. It contains structure only, no secret-shaped strings.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/thinkIdentity/les/internal/testutil"
)

func main() {
	persona := flag.String("persona", "dev-messy", "one of: "+strings.Join(testutil.Personas, ", "))
	out := flag.String("out", "", "folder to create (must not exist or be empty)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "mkhome: -out is required")
		os.Exit(2)
	}
	if err := testutil.BuildHome(*out, *persona); err != nil {
		fmt.Fprintln(os.Stderr, "mkhome:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s home to %s\n", *persona, *out)
}
