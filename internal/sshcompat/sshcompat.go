// Package sshcompat builds the SSH compatibility report: which hosts and
// clients cannot accept the ssh-mldsa44-ed25519 key type or the
// mlkem768x25519-sha256 key exchange yet, and why.
//
// The report gates phase 2 of the host key rotation: old host keys are only
// removed when it is clean. It is built from what a repository says (static
// evidence); live hosts are probed only when the caller names them.
package sshcompat

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/sshprobe"
)

// Capabilities a peer may lack.
const (
	HostKey = "ssh-mldsa44-ed25519"   // needs OpenSSH 10.6 on both ends
	Kex     = "mlkem768x25519-sha256" // needs OpenSSH 9.9
)

// KnownHost is one host key some client trusts (a known_hosts line).
type KnownHost struct {
	File    string
	Line    int
	Hosts   string // host pattern; hashed entries start with "|1|"
	KeyType string
}

// AuthorizedKey is one public key that grants access somewhere.
type AuthorizedKey struct {
	File      string
	Line      int
	KeyType   string
	Algorithm string
	Comment   string
	Source    string
}

// ClientPin is an algorithm list pinned in an ssh_config Host block.
type ClientPin struct {
	File    string
	Line    int
	Host    string // Host pattern, "*" for the global section
	Keyword string // lower-cased: kexalgorithms, hostkeyalgorithms, pubkeyacceptedalgorithms
	Value   string
}

// Image is a container image with an OpenSSH of known version.
type Image struct {
	File    string
	Line    int
	Image   string
	Version string // OpenSSH version, e.g. "9.6p1"
	Role    string // "server" when the image ships an sshd_config, else "client"
	// Static is set when the version comes from a table, not a running binary.
	Static bool
}

// Server is an sshd configuration in the repository.
type Server struct {
	File           string
	Line           int
	Version        string // empty when unknown
	PubkeyAccepted string // PubkeyAcceptedAlgorithms value, empty when unset
}

// Inventory is everything the report is built from.
type Inventory struct {
	KnownHosts     []KnownHost
	AuthorizedKeys []AuthorizedKey
	ClientPins     []ClientPin
	Images         []Image
	Servers        []Server
}

// Entry is one host or client that cannot accept something yet.
type Entry struct {
	Kind     string   `json:"kind"`   // host | client
	Name     string   `json:"name"`   // host name, Host pattern or image
	Source   string   `json:"source"` // file:line, or "probe"
	Cannot   []string `json:"cannot_accept"`
	Why      string   `json:"why"`
	Evidence string   `json:"evidence"` // static | probed
	// Blocking entries stop phase 2: removing the old host keys would lock
	// this peer out.
	Blocking bool `json:"blocks_old_key_removal"`
}

// KeyEntry is a classical user key still in use.
type KeyEntry struct {
	Source    string `json:"source"`
	KeyType   string `json:"key_type"`
	Algorithm string `json:"algorithm"`
	Comment   string `json:"comment,omitempty"`
}

// Report is the compatibility report.
type Report struct {
	Entries  []Entry    `json:"entries"`
	UserKeys []KeyEntry `json:"classical_user_keys"`
	// Unknown lists what could not be judged, so silence is never read as safe.
	Unknown []string `json:"unknown"`
	Probed  []string `json:"probed,omitempty"`
}

// Options tune a report.
type Options struct {
	// Probe lists host:port addresses to probe live. Empty means no network
	// connection is made.
	Probe []string
	// ProbeFunc replaces sshprobe.Probe in tests.
	ProbeFunc func(addr string, spec sshprobe.Spec) (sshprobe.Result, error)
}

// Clean reports whether nothing blocks removing the old host keys.
func (r *Report) Clean() bool { return len(r.Blockers()) == 0 }

// Blockers returns the entries that block phase 2.
func (r *Report) Blockers() []Entry {
	var out []Entry
	for _, e := range r.Entries {
		if e.Blocking {
			out = append(out, e)
		}
	}
	return out
}

func isHybridKey(t string) bool { return sshprobe.IsHybridHostKey(t) }

func plainList(value string) ([]string, bool) {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if value == "" || strings.ContainsAny(value[:1], "+-^") || strings.ContainsAny(value, "{$<") {
		return nil, false
	}
	return strings.Split(value, ","), true
}

func has(list []string, pred func(string) bool) bool {
	for _, x := range list {
		if pred(strings.TrimSpace(x)) {
			return true
		}
	}
	return false
}

// Build computes the report.
func Build(inv Inventory, opts Options) *Report {
	rep := &Report{}
	loc := func(file string, line int) string { return fmt.Sprintf("%s:%d", file, line) }

	// Hosts: a known_hosts file that holds only classical keys for a host
	// means its clients cannot verify the host once the classical key goes.
	type hostState struct {
		types  []string
		hybrid bool
		source string
	}
	hosts := map[string]*hostState{}
	var order []string
	for _, k := range inv.KnownHosts {
		name := k.Hosts
		if name == "" {
			name = "(unnamed entry)"
		}
		key := k.File + "\x00" + name
		st, ok := hosts[key]
		if !ok {
			st = &hostState{source: loc(k.File, k.Line)}
			hosts[key] = st
			order = append(order, key)
		}
		st.types = append(st.types, k.KeyType)
		st.hybrid = st.hybrid || isHybridKey(k.KeyType)
	}
	for _, key := range order {
		st := hosts[key]
		if st.hybrid {
			continue
		}
		name := key[strings.Index(key, "\x00")+1:]
		if strings.HasPrefix(name, "|1|") {
			name = "(hashed host name)"
		}
		rep.Entries = append(rep.Entries, Entry{Kind: "host", Name: name, Source: st.source, Cannot: []string{HostKey}, Evidence: "static", Blocking: true,
			Why: fmt.Sprintf("known_hosts holds only %s for this host. Clients that trust this file cannot verify the host by an ssh-mldsa44-ed25519 key until that key is added here (or learned through UpdateHostKeys while the old key is still served).", strings.Join(st.types, ", "))})
	}

	// Clients: pinned lists in ssh_config.
	for _, p := range inv.ClientPins {
		names, ok := plainList(p.Value)
		if !ok {
			if strings.ContainsAny(p.Value, "{$<") {
				rep.Unknown = append(rep.Unknown, fmt.Sprintf("%s: %s for Host %s comes from a template (%s); the rendered list was not examined.", loc(p.File, p.Line), p.Keyword, p.Host, p.Value))
			}
			continue // "+", "-" and "^" keep the client's defaults
		}
		switch p.Keyword {
		case "hostkeyalgorithms":
			if !has(names, isHybridKey) {
				rep.Entries = append(rep.Entries, Entry{Kind: "client", Name: "Host " + p.Host, Source: loc(p.File, p.Line), Cannot: []string{HostKey}, Evidence: "static", Blocking: true,
					Why: "HostKeyAlgorithms is pinned to " + p.Value + ". This client refuses a host that only has an ssh-mldsa44-ed25519 key."})
			}
		case "kexalgorithms":
			if !has(names, func(s string) bool { return s == Kex }) {
				why := "KexAlgorithms is pinned to " + p.Value + "."
				if has(names, sshprobe.IsHybridKex) {
					why += " It keeps the older sntrup761 hybrid, which the aligned and compatible profiles still accept; the strict profile refuses it."
				} else {
					why += " It has no post-quantum hybrid; a server on the aligned or strict profile refuses this client."
				}
				rep.Entries = append(rep.Entries, Entry{Kind: "client", Name: "Host " + p.Host, Source: loc(p.File, p.Line), Cannot: []string{Kex}, Evidence: "static", Why: why})
			}
		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			if !has(names, isHybridKey) {
				rep.Entries = append(rep.Entries, Entry{Kind: "client", Name: "Host " + p.Host, Source: loc(p.File, p.Line), Cannot: []string{HostKey}, Evidence: "static",
					Why: "PubkeyAcceptedAlgorithms is pinned to " + p.Value + ". This client will not offer an ssh-mldsa44-ed25519 user key."})
			}
		}
	}

	// Images with an OpenSSH too old for one or both.
	for _, im := range inv.Images {
		if im.Version == "" {
			rep.Unknown = append(rep.Unknown, fmt.Sprintf("%s: the OpenSSH version of image %s is not known.", loc(im.File, im.Line), im.Image))
			continue
		}
		var cannot []string
		if ok, known := sshprobe.AtLeast(im.Version, 10, 6); known && !ok {
			cannot = append(cannot, HostKey)
		}
		if ok, known := sshprobe.AtLeast(im.Version, 9, 9); known && !ok {
			cannot = append(cannot, Kex)
		}
		if len(cannot) == 0 {
			continue
		}
		kind := "client"
		if im.Role == "server" {
			kind = "host"
		}
		why := fmt.Sprintf("The image ships OpenSSH %s.", im.Version)
		if im.Static {
			why = fmt.Sprintf("The base image's packages provide OpenSSH %s (from Pledge's image table, not read from a running binary).", im.Version)
		}
		if a, b, _ := sshprobe.OpenSSHVersion(im.Version); a == 10 && (b == 4 || b == 5) {
			why += " 10.4 and 10.5 have only an experimental @openssh.com variant of the key type; keys made with it must be regenerated."
		}
		why += " ssh-mldsa44-ed25519 needs 10.6, mlkem768x25519-sha256 needs 9.9."
		rep.Entries = append(rep.Entries, Entry{Kind: kind, Name: im.Image, Source: loc(im.File, im.Line), Cannot: cannot, Why: why, Evidence: "static", Blocking: true})
	}

	// Servers that would refuse a hybrid user key.
	for _, s := range inv.Servers {
		if names, ok := plainList(s.PubkeyAccepted); ok && !has(names, isHybridKey) {
			rep.Entries = append(rep.Entries, Entry{Kind: "host", Name: s.File, Source: loc(s.File, s.Line), Cannot: []string{HostKey}, Evidence: "static",
				Why: "PubkeyAcceptedAlgorithms is pinned to " + s.PubkeyAccepted + ". This server refuses ssh-mldsa44-ed25519 user keys."})
		}
		if s.Version == "" {
			rep.Unknown = append(rep.Unknown, fmt.Sprintf("%s: nothing in the repository says which OpenSSH version reads this sshd_config.", loc(s.File, s.Line)))
		}
	}

	for _, k := range inv.AuthorizedKeys {
		if !isHybridKey(k.KeyType) {
			rep.UserKeys = append(rep.UserKeys, KeyEntry{Source: loc(k.File, k.Line), KeyType: k.KeyType, Algorithm: k.Algorithm, Comment: k.Comment})
		}
	}

	// Live hosts, only on request.
	probe := opts.ProbeFunc
	if probe == nil {
		probe = sshprobe.Probe
	}
	for _, addr := range opts.Probe {
		rep.Probed = append(rep.Probed, addr)
		res, err := probe(addr, sshprobe.Spec{NoExchange: true,
			Kex:     []string{Kex, "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"},
			HostKey: []string{HostKey, "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}})
		if err != nil {
			rep.Unknown = append(rep.Unknown, fmt.Sprintf("%s: could not be probed: %v", addr, err))
			continue
		}
		var cannot, why []string
		if !res.OffersHostKey(HostKey) {
			cannot = append(cannot, HostKey)
			why = append(why, "it offers host key algorithms "+strings.Join(res.ServerHostKey, ","))
		}
		if !res.OffersKex(Kex) {
			cannot = append(cannot, Kex)
			why = append(why, "it offers no mlkem768x25519-sha256")
		}
		if len(cannot) > 0 {
			rep.Entries = append(rep.Entries, Entry{Kind: "host", Name: addr, Source: "probe", Cannot: cannot, Evidence: "probed", Blocking: !res.OffersHostKey(HostKey),
				Why: fmt.Sprintf("The server answers as %s; %s.", res.Banner, strings.Join(why, " and "))})
		}
	}
	sort.SliceStable(rep.Entries, func(i, j int) bool { return rep.Entries[i].Kind > rep.Entries[j].Kind })
	return rep
}

// JSON renders the report.
func (r *Report) JSON() ([]byte, error) {
	out := struct {
		*Report
		Clean bool `json:"clean"`
	}{r, r.Clean()}
	if out.Entries == nil {
		out.Entries = []Entry{}
	}
	return json.MarshalIndent(out, "", "  ")
}

func cell(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ") }

// Markdown renders the report for a pull request or a file.
func (r *Report) Markdown() string {
	var sb strings.Builder
	sb.WriteString("# SSH compatibility report\n\n")
	if r.Clean() {
		sb.WriteString("Nothing found here blocks removing the old host keys.")
	} else {
		fmt.Fprintf(&sb, "**%d host(s) or client(s) block removing the old host keys.** Keep the classical host keys until each is resolved.", len(r.Blockers()))
	}
	sb.WriteString(" This report covers what the repository shows")
	if len(r.Probed) > 0 {
		sb.WriteString(" and the hosts probed live (" + strings.Join(r.Probed, ", ") + ")")
	}
	sb.WriteString("; clients configured elsewhere are not visible to it.\n\n")
	section := func(title, kind string) {
		var rows []Entry
		for _, e := range r.Entries {
			if e.Kind == kind {
				rows = append(rows, e)
			}
		}
		fmt.Fprintf(&sb, "## %s\n\n", title)
		if len(rows) == 0 {
			sb.WriteString("None found.\n\n")
			return
		}
		sb.WriteString("| Name | Cannot accept yet | Why | Source | Blocks old key removal |\n|---|---|---|---|---|\n")
		for _, e := range rows {
			blocks := "no"
			if e.Blocking {
				blocks = "yes"
			}
			fmt.Fprintf(&sb, "| %s | %s | %s | %s (%s) | %s |\n", cell(e.Name), cell(strings.Join(e.Cannot, ", ")), cell(e.Why), cell(e.Source), e.Evidence, blocks)
		}
		sb.WriteString("\n")
	}
	section("Hosts", "host")
	section("Clients", "client")
	sb.WriteString("## User keys still classical\n\n")
	if len(r.UserKeys) == 0 {
		sb.WriteString("None found.\n\n")
	} else {
		sb.WriteString("These keys keep working during the rotation. Their owners generate the replacement; Pledge never creates private keys.\n\n| Key | Algorithm | Comment | Source |\n|---|---|---|---|\n")
		for _, k := range r.UserKeys {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", cell(k.KeyType), cell(k.Algorithm), cell(k.Comment), cell(k.Source))
		}
		sb.WriteString("\n")
	}
	if len(r.Unknown) > 0 {
		sb.WriteString("## Not determined\n\n")
		for _, u := range r.Unknown {
			sb.WriteString("- " + u + "\n")
		}
		sb.WriteString("\n")
	}
	return sb.String()
}
