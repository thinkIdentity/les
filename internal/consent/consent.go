// Package consent shows what LES will and will never do, and asks the user to
// choose categories and confirm (component C03).
//
// Rules (01 §3.1, 09 A1):
//   - Nothing is selected by default; an empty choice, EOF, an unreadable
//     answer or anything other than "y"/"yes" at the final prompt declines.
//   - --yes skips the questions but the consent text is still printed, and the
//     decision records Method "flag".
//   - This package reads only from the io.Reader it is given. It never touches
//     the file system, environment or other programs.
package consent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/thinkIdentity/les/internal/model"
)

// Method records how consent was given.
type Method string

// Consent methods.
const (
	Interactive Method = "interactive"
	Flag        Method = "flag"
)

// maxAttempts is how many unreadable category answers are tolerated before
// declining.
const maxAttempts = 3

// maxLine caps one answer, so a stream with no newline cannot grow memory.
const maxLine = 1024

// Request is everything the consent screen needs. It is built from flags and
// fixed text only; no system access is needed to build it.
type Request struct {
	OS         string         // GOOS whose wording to use: darwin, linux or windows
	Version    string         // LES version shown in the header
	Candidates []model.Domain // categories offered (from --only / --exclude-domain)
	ReportDir  string         // where the report will be written
	Elevated   bool           // --elevated was given
	Yes        bool           // --yes was given
}

// Decision is the outcome of the consent step.
type Decision struct {
	Accepted bool
	Domains  []model.Domain // accepted categories, canonical order; empty when declined
	Method   Method
}

// osText holds the OS-specific lines of the consent screen.
type osText struct {
	reads []string
	note  string
}

var texts = map[string]osText{
	"darwin": {
		reads: []string{
			"~/.aws  ~/.ssh  ~/.config  ~/.npmrc  shell history",
			"~/Library/LaunchAgents  IDE and browser extension manifests",
			"macOS settings, through built-in read-only tools (fdesetup, spctl, ...)",
		},
		note: "macOS may ask whether LES may read Desktop, Documents or Downloads.\nSaying no is fine: those folders are listed as \"not scanned\".",
	},
	"linux": {
		reads: []string{
			"~/.aws  ~/.ssh  ~/.config  ~/.npmrc  shell history",
			"systemd user units  crontab  IDE and browser extension manifests",
			"system settings, from /etc, /proc and read-only tools (lsblk, systemctl, ...)",
		},
		note: "Checks that need root show as \"Unknown\" unless you use --elevated. They never count as a pass.",
	},
	"windows": {
		reads: []string{
			`%USERPROFILE%\.aws  .ssh  .npmrc  AppData\Roaming configs`,
			"PSReadLine history  Run keys  scheduled tasks  extension manifests",
			"Windows settings, from the registry and read-only tools (PowerShell Get-* cmdlets, ...)",
		},
		note: "Windows may show a SmartScreen or antivirus prompt for unsigned test builds.\nLES reads credential locations the way an infostealer would, but sends nothing.",
	},
}

// Render writes the consent text: what will be read, what will never happen
// and where the report goes. It is printed in both interactive and --yes mode.
func Render(w io.Writer, req Request) error {
	t, ok := texts[req.OS]
	if !ok {
		return fmt.Errorf("consent text: unsupported OS %q", req.OS)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "LES %s · Local Exposure Scanner · offline · read-only\n\n", req.Version)
	b.WriteString("Checks this computer the way an infostealer would, without anything leaving it.\n")
	b.WriteString("Nothing is read until you choose what to scan and confirm.\n\n")
	b.WriteString("Will read (only for the categories you choose):\n")
	for _, l := range t.reads {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	b.WriteString("\nWill never:\n")
	for _, l := range []string{
		"use the network: no upload, download, update check or telemetry",
		"install or change anything: the scan is read-only",
		"show, save or log secret values: only type, location and count",
		"open browser cookie, password or history databases",
		"open cloud-only files (iCloud, OneDrive, Dropbox) or network drives",
	} {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	fmt.Fprintf(&b, "\nReport: %s  (only you can open it)\n", req.ReportDir)
	if req.Elevated {
		b.WriteString("--elevated: admin-only checks are included. You are asked again before they run.\n")
	}
	fmt.Fprintf(&b, "%s\n", t.note)
	_, err := io.WriteString(w, b.String())
	return err
}

// Ask renders the consent text and returns the user's decision. In --yes mode
// it accepts every candidate without reading from in. Any read or parse
// failure declines; the returned error is non-nil only for output failures or
// an invalid request.
func Ask(in io.Reader, out io.Writer, req Request) (Decision, error) {
	declined := Decision{Method: Interactive}
	if err := Render(out, req); err != nil {
		return declined, err
	}
	if req.Yes {
		names := make([]string, len(req.Candidates))
		for i, d := range req.Candidates {
			names[i] = string(d)
		}
		list := strings.Join(names, ", ")
		if list == "" {
			list = "host facts only"
		}
		_, err := fmt.Fprintf(out, "\nConsent given with --yes for: %s\n", list)
		return Decision{Accepted: err == nil, Domains: slices.Clone(req.Candidates), Method: Flag}, err
	}
	if len(req.Candidates) == 0 {
		return declined, errors.New("consent: no categories to offer")
	}

	r := bufio.NewReaderSize(in, maxLine)
	fmt.Fprint(out, "\nWhat to scan (nothing is selected yet):\n")
	for i, d := range req.Candidates {
		info, _ := d.Info()
		fmt.Fprintf(out, "  %d  %-4s %-16s %s\n", i+1, info.Key, info.Name, info.Description)
	}

	var chosen []model.Domain
	for attempt := 1; ; attempt++ {
		fmt.Fprint(out, "\nChoose categories: numbers or keys separated by commas, \"all\", or Enter for none\n> ")
		line, eof := readLine(r)
		if strings.TrimSpace(line) == "" {
			fmt.Fprint(out, "\nNo categories chosen. Nothing was read.\n")
			return declined, nil
		}
		sel, err := parseSelection(line, req.Candidates)
		if err == nil {
			chosen = sel
			break
		}
		fmt.Fprintf(out, "%v\n", err)
		if eof || attempt >= maxAttempts {
			fmt.Fprint(out, "Declined. Nothing was read.\n")
			return declined, nil
		}
	}

	noun := "categories"
	if len(chosen) == 1 {
		noun = "category"
	}
	fmt.Fprintf(out, "\nScan %d selected %s (%s)? [y/N] ", len(chosen), noun, joinDomains(chosen))
	answer, _ := readLine(r)
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return Decision{Accepted: true, Domains: chosen, Method: Interactive}, nil
	}
	fmt.Fprint(out, "Declined. Nothing was read.\n")
	return declined, nil
}

// readLine reads one line (without the newline). eof is true when the input
// ended; an over-long line is truncated to maxLine and its rest discarded.
func readLine(r *bufio.Reader) (line string, eof bool) {
	b, isPrefix, err := r.ReadLine()
	line = string(b)
	for isPrefix && err == nil {
		_, isPrefix, err = r.ReadLine()
	}
	return line, err != nil
}

// parseSelection turns "1,3", "sec os", "all" into domains, in canonical order.
func parseSelection(line string, candidates []model.Domain) ([]model.Domain, error) {
	fields := strings.FieldsFunc(strings.ToLower(line), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(fields) == 1 && (fields[0] == "all" || fields[0] == "a") {
		return slices.Clone(candidates), nil
	}
	var out []model.Domain
	for _, f := range fields {
		if n, err := strconv.Atoi(f); err == nil {
			if n < 1 || n > len(candidates) {
				return nil, fmt.Errorf("%d is not on the list (1-%d)", n, len(candidates))
			}
			out = append(out, candidates[n-1])
			continue
		}
		d := model.Domain(f)
		if !slices.Contains(candidates, d) {
			return nil, fmt.Errorf("%q is not one of the offered categories", f)
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("no category recognised")
	}
	return model.SortDomains(out), nil
}

func joinDomains(ds []model.Domain) string {
	s := make([]string, len(ds))
	for i, d := range ds {
		s[i] = string(d)
	}
	return strings.Join(s, ", ")
}
