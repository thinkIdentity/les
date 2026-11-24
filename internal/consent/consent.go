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
	Text       *Text          // wording; nil means English
}

func (r Request) text() *Text {
	if r.Text != nil {
		return r.Text
	}
	return &English
}

// Decision is the outcome of the consent step.
type Decision struct {
	Accepted bool
	Domains  []model.Domain // accepted categories, canonical order; empty when declined
	Method   Method
}

// Render writes the consent text: what will be read, what will never happen
// and where the report goes. It is printed in both interactive and --yes mode.
func Render(w io.Writer, req Request) error {
	tx := req.text()
	t, ok := tx.OS[req.OS]
	if !ok {
		return fmt.Errorf("consent text: unsupported OS %q", req.OS)
	}
	var b strings.Builder
	fmt.Fprintf(&b, tx.Header, req.Version)
	for _, l := range tx.Intro {
		b.WriteString(l + "\n")
	}
	b.WriteString("\n" + tx.WillRead + "\n")
	for _, l := range t.Reads {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	b.WriteString("\n" + tx.WillNever + "\n")
	for _, l := range tx.Never {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	fmt.Fprintf(&b, tx.Report, req.ReportDir)
	if req.Elevated {
		b.WriteString(tx.Elevated)
	}
	fmt.Fprintf(&b, "%s\n", t.Note)
	_, err := io.WriteString(w, b.String())
	return err
}

// Ask renders the consent text and returns the user's decision. In --yes mode
// it accepts every candidate without reading from in. Any read or parse
// failure declines; the returned error is non-nil only for output failures or
// an invalid request.
func Ask(in io.Reader, out io.Writer, req Request) (Decision, error) {
	tx := req.text()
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
			list = tx.HostOnly
		}
		_, err := fmt.Fprintf(out, tx.YesGiven, list)
		return Decision{Accepted: err == nil, Domains: slices.Clone(req.Candidates), Method: Flag}, err
	}
	if len(req.Candidates) == 0 {
		return declined, errors.New("consent: no categories to offer")
	}

	r := bufio.NewReaderSize(in, maxLine)
	fmt.Fprint(out, tx.WhatToScan)
	for i, d := range req.Candidates {
		info, _ := d.Info()
		fmt.Fprintf(out, "  %d  %-4s %-16s %s\n", i+1, info.Key, info.Name, info.Description)
	}

	var chosen []model.Domain
	for attempt := 1; ; attempt++ {
		fmt.Fprint(out, tx.Choose)
		line, eof := readLine(r)
		if strings.TrimSpace(line) == "" {
			fmt.Fprint(out, tx.NoneChosen)
			return declined, nil
		}
		sel, err := parseSelection(line, req.Candidates, tx)
		if err == nil {
			chosen = sel
			break
		}
		fmt.Fprintf(out, "%v\n", err)
		if eof || attempt >= maxAttempts {
			fmt.Fprint(out, tx.Declined)
			return declined, nil
		}
	}

	confirm := tx.ConfirmMany
	if len(chosen) == 1 {
		confirm = tx.ConfirmOne
	}
	fmt.Fprintf(out, confirm, len(chosen), joinDomains(chosen))
	answer, _ := readLine(r)
	if slices.Contains(tx.YesWords, strings.ToLower(strings.TrimSpace(answer))) {
		return Decision{Accepted: true, Domains: chosen, Method: Interactive}, nil
	}
	fmt.Fprint(out, tx.Declined)
	return declined, nil
}

// AdminCheck is one admin-only check offered in the second consent.
type AdminCheck struct {
	ID, Title string
}

// AskElevated is the second consent (README-Architecture §13): with
// --elevated, and only once LES has found for itself that it is running as
// administrator/root, it lists the admin-only checks in scope and asks
// again. Default No: anything but "y"/"yes", EOF or a read error skips them.
// With --yes the list is still printed and the checks are accepted. A nil
// text means English. It reads only from in.
func AskElevated(in io.Reader, out io.Writer, checks []AdminCheck, yes bool, text *Text) (bool, error) {
	tx := text
	if tx == nil {
		tx = &English
	}
	if len(checks) == 0 {
		return false, nil
	}
	var b strings.Builder
	b.WriteString(tx.AdminTitle + tx.AdminIntro)
	for _, c := range checks {
		fmt.Fprintf(&b, "  %-7s %s\n", c.ID, c.Title)
	}
	b.WriteString(tx.AdminPromise)
	if yes {
		b.WriteString(tx.AdminYes)
		_, err := io.WriteString(out, b.String())
		return err == nil, err
	}
	fmt.Fprintf(&b, tx.AdminAsk, len(checks))
	if _, err := io.WriteString(out, b.String()); err != nil {
		return false, err
	}
	answer, _ := readLine(bufio.NewReaderSize(in, maxLine))
	if slices.Contains(tx.YesWords, strings.ToLower(strings.TrimSpace(answer))) {
		return true, nil
	}
	_, err := io.WriteString(out, tx.AdminSkipped)
	return false, err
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
func parseSelection(line string, candidates []model.Domain, tx *Text) ([]model.Domain, error) {
	fields := strings.FieldsFunc(strings.ToLower(line), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(fields) == 1 && slices.Contains(tx.AllWords, fields[0]) {
		return slices.Clone(candidates), nil
	}
	var out []model.Domain
	for _, f := range fields {
		if n, err := strconv.Atoi(f); err == nil {
			if n < 1 || n > len(candidates) {
				return nil, fmt.Errorf(tx.NotOnList, n, len(candidates))
			}
			out = append(out, candidates[n-1])
			continue
		}
		d := model.Domain(f)
		if !slices.Contains(candidates, d) {
			return nil, fmt.Errorf(tx.NotOffered, f)
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New(tx.NoneKnown)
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
