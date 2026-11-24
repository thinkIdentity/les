// Package windows holds the Windows checks (component C15): the OS
// baseline (OS-01…18) now, persistence, network and browser checks next.
// Values come from the registry (read-only, declared keys only), from one
// fixed PowerShell inventory script per scan that returns JSON (09 F2, F3),
// and from a few allow-listed tools whose output does not depend on the
// display language. The package compiles on every OS, so its tests run on
// every CI runner.
package windows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/safeexec"
)

const goos = "windows"

type check struct {
	m   model.CheckMeta
	run func(ctx context.Context, e *env.Env) model.Result
}

func (c check) Meta() model.CheckMeta                            { return c.m }
func (c check) Run(ctx context.Context, e *env.Env) model.Result { return c.run(ctx, e) }

// spec declares what a check reads besides its commands.
type spec struct {
	reads, registry []string
}

// inventoryCheckTimeout lets a check wait for the inventory script
// (safeexec.InventoryTimeout) instead of being abandoned at the engine's
// default 15 s.
const inventoryCheckTimeout = safeexec.InventoryTimeout + time.Minute

func register(m model.CheckMeta, s spec, run func(ctx context.Context, e *env.Env) model.Result) {
	m.Reads, m.Registry = s.reads, s.registry
	if slices.Contains(m.Commands, string(safeexec.WindowsInventory)) {
		m.Timeout = inventoryCheckTimeout
	}
	checks.Register(check{m, run})
}

func meta(d model.Domain, id, title string, sev model.Severity, step int, why, fix string, effort int, c []model.CommandID, refs ...string) model.CheckMeta {
	return oskit.Meta(goos, d, id, title, sev, step, why, fix, effort, c, refs...)
}

func cmds(ids ...model.CommandID) []model.CommandID { return ids }

// inventory is the JSON the inventory script returns (safeexec.InventoryScript).
// PowerShell writes enums as numbers and booleans as true/false, but older
// versions and some properties differ, so flexible types are used.
type inventory struct {
	Defender *struct {
		AMRunningMode             string
		AMServiceEnabled          flexBool
		RealTimeProtectionEnabled flexBool
		AntivirusEnabled          flexBool
		AntivirusSignatureAge     flexInt
	}
	DefenderPrefs *struct{ EnableControlledFolderAccess flexInt }
	AV            []struct {
		DisplayName  string  `json:"displayName"`
		ProductState flexInt `json:"productState"`
	}
	Firewall []struct {
		Name                                        string
		Enabled                                     flexBool
		DefaultInboundAction, DefaultOutboundAction flexInt
	}
	Listen []struct {
		LocalAddress  string
		LocalPort     flexInt
		OwningProcess flexInt
	}
	Hotfix    []string
	Vpn       []struct{ Name string }
	Guest     *struct{ Enabled flexBool }
	BitLocker *flexInt
}

// flexBool accepts true/false, 1/0 and "True"/"False".
type flexBool bool

func (b *flexBool) UnmarshalJSON(d []byte) error {
	s := strings.Trim(strings.ToLower(string(d)), `"`)
	*b = s == "true" || s == "1"
	return nil
}

// flexInt accepts numbers and numeric strings; "null" stays 0.
type flexInt int64

func (n *flexInt) UnmarshalJSON(d []byte) error {
	s := strings.Trim(string(d), `"`)
	if s == "null" || s == "" {
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return nil // an unexpected shape: leave 0
		}
		v = int64(f)
	}
	*n = flexInt(v)
	return nil
}

// inv runs the inventory script once per scan and decodes it.
func inv(ctx context.Context, e *env.Env) (*inventory, string) {
	o := oskit.RunShared(ctx, e, safeexec.WindowsInventory)
	if !o.OK() {
		return nil, o.Why("PowerShell")
	}
	var v inventory
	if err := json.Unmarshal(bytes.TrimPrefix([]byte(o.Text), []byte{0xEF, 0xBB, 0xBF}), &v); err != nil {
		return nil, "PowerShell returned output LES could not read"
	}
	return &v, ""
}

// reg reads one registry value. found is false when the key or value does
// not exist; err is set when the registry could not be read.
func reg(e *env.Env, key, name string) (v platform.RegValue, found bool, err error) {
	if e.Registry == nil {
		return v, false, errors.New("the registry is not available")
	}
	v, err = e.Registry.Value(key, name)
	if errors.Is(err, platform.ErrRegistryNotFound) {
		return v, false, nil
	}
	return v, err == nil, err
}

// regNum reads a DWORD (or a numeric string).
func regNum(e *env.Env, key, name string) (n uint64, found bool, err error) {
	v, found, err := reg(e, key, name)
	if !found {
		return 0, false, err
	}
	if v.Type == platform.RegDWORD || v.Type == platform.RegQWORD {
		return v.Num, true, nil
	}
	x, perr := strconv.ParseUint(strings.TrimSpace(v.Str), 10, 64)
	return x, perr == nil, nil
}

// parseTime reads the culture-invariant 'o' format PowerShell writes.
func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.9999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func isNotFound(err error) bool { return errors.Is(err, platform.ErrRegistryNotFound) }
