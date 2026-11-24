package oskit

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

// sensitiveDomains are names whose redirection in a hosts file would let an
// attacker serve code, updates or sign-in pages (NET-03).
var sensitiveDomains = []string{
	"github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com",
	"crates.io", "rubygems.org", "golang.org", "proxy.golang.org", "docker.io", "docker.com", "apple.com", "icloud.com",
	"microsoft.com", "windowsupdate.com", "microsoftonline.com", "live.com", "google.com", "googleapis.com", "gstatic.com",
	"okta.com", "auth0.com", "onelogin.com", "1password.com", "bitwarden.com", "anthropic.com", "openai.com",
}

func sensitive(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range sensitiveDomains {
		if n == d || strings.HasSuffix(n, "."+d) {
			return true
		}
	}
	return false
}

// defaultHostNames are the names operating systems map by default.
var defaultHostNames = []string{"localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet",
	"ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"}

// HostsResult rates a hosts file (NET-03). Blocking entries (0.0.0.0,
// loopback) are harmless; a sensitive domain sent anywhere else is High;
// any name sent to a public address is Medium; names on private networks
// (a NAS, a lab box) are listed but not failed.
func HostsResult(e *env.Env, file, hostname string) model.Result {
	const id = "NET-03"
	b, ok := ReadSmall(e, file)
	if !ok {
		return Unknown(id, file+" could not be read")
	}
	r := model.Result{CheckID: id, Status: model.Pass}
	blocked, local := 0, 0
	var sev model.Severity
	for _, line := range strings.Split(string(b), "\n") { // the hosts file holds names and addresses, not secrets
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(strings.Split(f[0], "%")[0])
		if err != nil {
			continue
		}
		for _, name := range f[1:] {
			lname := strings.ToLower(name)
			switch {
			case addr.IsUnspecified() || addr.IsLoopback():
				if sensitive(lname) {
					blocked++
				} else if !containsFold(defaultHostNames, lname) && !strings.EqualFold(lname, hostname) {
					blocked++
				}
				continue
			case addr.IsLinkLocalUnicast() || addr.IsMulticast() || containsFold(defaultHostNames, lname) || strings.EqualFold(lname, hostname):
				continue
			}
			s := model.Medium
			if sensitive(lname) {
				s = model.High
			} else if addr.IsPrivate() {
				local++
				continue
			}
			sev = max(sev, s)
			r.Status = model.Fail
			r.Count++
			if len(r.Evidence) < model.MaxEvidence {
				r.Evidence = append(r.Evidence, model.Evidence{Path: file, Class: "hosts_redirect", Label: model.SanitizeLabel(name + " → " + addr.String())})
			}
		}
	}
	if r.Status == model.Fail {
		r.Severity = sev
		return r
	}
	switch {
	case blocked > 0 && local > 0:
		r.Evidence = []model.Evidence{{Path: file, Label: plural(blocked, "blocking entry", "blocking entries") + ", " + plural(local, "local-network name", "local-network names")}}
	case blocked > 0:
		r.Evidence = []model.Evidence{{Path: file, Label: plural(blocked, "blocking entry", "blocking entries")}}
	case local > 0:
		r.Evidence = []model.Evidence{{Path: file, Label: plural(local, "local-network name", "local-network names")}}
	}
	r.Count = len(r.Evidence)
	return r
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// proxyEnv are the proxy variables most tools honour.
var proxyEnv = []string{"https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"}

// ProxyResult combines system proxy settings with proxy environment
// variables (NET-04). Only proxy hosts are shown, never user:password.
func ProxyResult(id string, e *env.Env, found []string) model.Result {
	if e.Getenv != nil {
		for _, n := range proxyEnv {
			if v, ok := e.Getenv(n); ok && strings.TrimSpace(v) != "" {
				found = append(found, "environment variable "+n+" → "+URLHost(v))
			}
		}
	}
	if len(found) == 0 {
		return Pass(id, "no proxy set")
	}
	r := model.Result{CheckID: id, Status: model.Fail, Count: len(found)}
	for _, f := range found[:min(len(found), model.MaxEvidence)] {
		r.Evidence = append(r.Evidence, model.Evidence{Class: "proxy_set", Label: model.SanitizeLabel(f)})
	}
	return r
}
