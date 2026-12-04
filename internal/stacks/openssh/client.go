package openssh

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshharness"
	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
)

// Client configuration (ssh_config). The recipe rewrites the algorithm
// lists a client pins so that the hybrid key exchange is preferred and the
// hybrid host and user key type is accepted, keeping every algorithm already
// listed: a client must still reach servers that have not moved yet.
//
// Where the new names go was decided from OpenSSH 10.6 itself (ssh -G with
// no configuration, and ssh_config.5 at V_10_6_P2): mlkem768x25519-sha256 is
// the first key exchange method, and ssh-mldsa44-ed25519 is the last host
// key and user key algorithm, after every classical one. A pinned
// HostKeyAlgorithms list is not reordered by the client for keys it already
// trusts, so a hybrid listed first would make a client that only knows a
// host's classical key fail host key verification against a server that
// offers both. Listed last, the client keeps verifying by the key it knows,
// learns the hybrid key through UpdateHostKeys, and uses it once the server
// serves nothing else.

// clientKeywords are the algorithm lists the client recipe reads and edits.
var clientKeywords = map[string]bool{"kexalgorithms": true, "hostkeyalgorithms": true, "pubkeyacceptedalgorithms": true,
	"pubkeyacceptedkeytypes": true, "casignaturealgorithms": true}

// clientPin is one pinned list in an ssh_config, with its value resolved
// when it comes from an Ansible list.
type clientPin struct {
	s     *source
	d     *Directive
	host  string // Host pattern, "*" for the global section
	value string // literal or resolved value
	lists []*yamlList
}

func (sc *scanResult) clientPins(s *source) (pins []clientPin, untraced bool) {
	for _, d := range s.cfg.Dirs {
		if !clientKeywords[d.Key] {
			continue
		}
		host := strings.TrimPrefix(strings.TrimPrefix(d.Block, "Host "), "Match ")
		if d.Block == "" {
			host = "*"
		}
		p := clientPin{s: s, d: d, host: host, value: d.Value}
		if d.Templated {
			lists := sc.resolveLists(s.rel, d.Value)
			if lists == nil {
				untraced = true
				pins = append(pins, p)
				continue
			}
			var all []string
			for _, l := range lists {
				all = append(all, l.Items...)
			}
			p.value, p.lists = strings.Join(all, ","), lists
		}
		pins = append(pins, p)
	}
	return pins, untraced
}

// clientNeed is what one pinned list lacks.
type clientNeed struct {
	pin      clientPin
	keyword  string
	newValue string
	min      int // OpenSSH version the new value needs
	why      string
}

func hybridCertNeeded(names []string) bool {
	for _, n := range names {
		if strings.HasSuffix(n, "-cert-v01@openssh.com") {
			return true
		}
	}
	return false
}

// needs computes the new value of each pinned list, or nothing when the
// list already lets the client use the hybrids.
func clientNeeds(pins []clientPin) []clientNeed {
	var out []clientNeed
	for _, p := range pins {
		if p.d.Templated && p.lists == nil {
			continue
		}
		mod, names := SplitList(p.value)
		switch p.d.Key {
		case "kexalgorithms":
			switch {
			case mod == "" || mod == "^":
				if len(names) > 0 && names[0] == policy.SSHKexMLKEM {
					continue
				}
				rest := []string{}
				for _, n := range names {
					if n != policy.SSHKexMLKEM {
						rest = append(rest, n)
					}
				}
				why := "the list has no mlkem768x25519-sha256"
				if containsStr(names, policy.SSHKexMLKEM) {
					why = "mlkem768x25519-sha256 is listed after " + names[0] + ", which the client prefers"
				}
				out = append(out, clientNeed{p, "KexAlgorithms", mod + strings.Join(append([]string{policy.SSHKexMLKEM}, rest...), ","), policy.SSHMinKex, why})
			}
		case "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "casignaturealgorithms":
			if mod != "" || hasHybrid(names) {
				continue // "+", "-" and "^" keep the defaults, which have the hybrid from 10.6
			}
			add := []string{sshprobe.HostKeyMLDSA44Ed25519}
			if p.d.Key != "casignaturealgorithms" && hybridCertNeeded(names) {
				add = []string{sshprobe.HostKeyMLDSA44Ed25519 + "-cert", sshprobe.HostKeyMLDSA44Ed25519}
			}
			out = append(out, clientNeed{p, p.d.Name, strings.Join(append(append([]string{}, names...), add...), ","), policy.SSHMinHostKey,
				"the list has no ssh-mldsa44-ed25519"})
		}
	}
	return out
}

// clientEndpoint describes an ssh_config that pins algorithms.
func (sc *scanResult) clientEndpoint(s *source) (finding.Endpoint, bool) {
	ep := finding.Endpoint{ID: finding.MakeID("openssh", s.rel, s.embedded+"\x00client"), Layer: "ssh", Stack: "openssh",
		Direction: finding.Outbound, File: s.rel, Name: "ssh client configuration", Attrs: map[string]string{"kind": KindClient}}
	pins, untraced := sc.clientPins(s)
	if len(pins) == 0 {
		return ep, false
	}
	var lines []string
	for _, p := range pins {
		if ep.Line == 0 {
			ep.Line = p.d.Line
		}
		if p.d.Key == "kexalgorithms" && !ep.GroupsSet {
			ep.GroupsSet, ep.GroupsRaw = true, p.d.Value
			if !p.d.Templated || p.lists != nil {
				ep.Groups = ApplyList(p.value, DefaultKex(""))
			}
		}
		lines = append(lines, fmt.Sprintf("%s|%s|%s", p.host, p.d.Key, p.value))
		ep.Sources = append(ep.Sources, src(p.d.Key, s.rel, p.d))
		for _, l := range p.lists {
			ep.Sources = append(ep.Sources, finding.Source{Role: "value", File: l.File, Line: l.KeyLine, Text: l.Name + ": [" + strings.Join(l.Items, ", ") + "]", Via: "Ansible variable " + l.Name})
			ep.Attrs["via"] = "ansible-list"
		}
	}
	ep.Templated = untraced
	ep.Attrs["pins"] = strings.Join(lines, "\n")
	if s.cfg.TemplateLogic {
		ep.Attrs["template_logic"] = "true"
	}
	if s.embedded != "" {
		ep.Attrs["embedded"] = s.embedded
	}
	ro := sc.clientRunsOn(s)
	if ro.Version != "" {
		ep.StackVersion = ro.Version
	}
	if ro.Source != "" {
		ep.Attrs["client_version_source"] = ro.Source
	}
	if len(ro.Unknown) > 0 {
		ep.Attrs["client_unknown"] = strings.Join(ro.Unknown, ", ")
	}
	if shared := sc.sharedWithServer(pins); shared != "" {
		ep.Attrs["shared_with_server"] = shared
	}
	return ep, true
}

// clientRunsOn finds which OpenSSH client reads the configuration: the
// image a Dockerfile copies it into, the release its path names, or the
// platforms of the Ansible role it belongs to.
func (sc *scanResult) clientRunsOn(s *source) runsOn {
	if df, _ := sc.dockerfileFor(s.rel); df != nil {
		if st, ok := df.Final(); ok {
			v := OpenSSHOfImage(st.Image)
			ro := runsOn{Kind: "dockerfile", Image: st.Image, Version: v, Source: fmt.Sprintf("the image %s builds (%s, OpenSSH %s)", df.Path, st.Image, orUnknown(v))}
			return ro
		}
	}
	if v, release := HostReleaseOfPath(s.rel); v != "" {
		return runsOn{Kind: "path", Version: v, Source: release + " (OpenSSH " + v + "), named in the file's path"}
	}
	if ro, ok := rolePlatforms(sc.r, s.rel); ok {
		return ro
	}
	return runsOn{}
}

// sharedWithServer names the server templates that render the same Ansible
// lists as the client: a change to the list changes sshd too.
func (sc *scanResult) sharedWithServer(pins []clientPin) string {
	var names []string
	for _, p := range pins {
		for _, l := range p.lists {
			for _, u := range sc.units {
				for _, key := range []string{"kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms"} {
					if s, d := u.effective(key); d != nil && d.Templated && strings.Contains(d.Value, l.Name) {
						names = append(names, fmt.Sprintf("`%s` (also rendered into %s by %s)", l.Name, d.Name, s.rel))
					}
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return strings.Join(out, "; ")
}

// classifyClient judges a client configuration.
func classifyClient(f finding.Finding, ep finding.Endpoint) finding.Finding {
	var kexNeed, keyNeed []string
	for _, pin := range strings.Split(ep.Attrs["pins"], "\n") {
		p := strings.SplitN(pin, "|", 3)
		if len(p) != 3 || strings.Contains(p[2], "{") {
			continue
		}
		fake := clientPin{d: &Directive{Key: p[1], Name: p[1], Value: p[2]}, value: p[2], host: p[0]}
		for _, n := range clientNeeds([]clientPin{fake}) {
			if n.keyword == "KexAlgorithms" {
				kexNeed = append(kexNeed, "Host "+p[0]+" ("+n.why+")")
			} else {
				keyNeed = append(keyNeed, n.keyword+" for Host "+p[0])
			}
		}
	}
	v, known := versionNumber(ep.StackVersion)
	switch {
	case ep.Templated:
		// Part of the configuration could not be traced: the rendered
		// file cannot be tested, so nothing is rewritten.
		f.Status = finding.StatusRecorded
		f.Code = finding.SSHKexClassical
		f.Message = "This client configuration pins algorithms through template expressions that were not traced."
		if len(keyNeed) > 0 {
			f.Code = finding.SSHHostKeyClassical
			f.Message += " The traced part pins " + strings.Join(keyNeed, ", ") + " without ssh-mldsa44-ed25519."
		}
		f.Fix = "Check that the rendered lists include mlkem768x25519-sha256 and ssh-mldsa44-ed25519."
		return f
	case len(kexNeed)+len(keyNeed) == 0:
		f.Code, f.Status, f.Message = finding.SSHReady, finding.StatusReady, "The pinned client algorithms let the client use mlkem768x25519-sha256 and ssh-mldsa44-ed25519."
		return f
	case known && (len(keyNeed) > 0 && v < policy.SSHMinHostKey || len(kexNeed) > 0 && v < policy.SSHMinKex):
		f.Code = finding.SSHTooOld
		f.Message = fmt.Sprintf("The client that reads this file is OpenSSH %s (%s); it refuses to start when an algorithm name it does not know is configured.", ep.StackVersion, ep.Attrs["client_version_source"])
		f.Fix = "Move the client to OpenSSH 10.6 or newer, then add the hybrids to the pinned lists."
		return f
	case len(kexNeed) > 0:
		f.Code = finding.SSHKexClassical
		f.Message = "This client configuration pins KexAlgorithms so that mlkem768x25519-sha256 is not negotiated: " + strings.Join(kexNeed, ", ") + "."
	default:
		f.Code = finding.SSHHostKeyClassical
		f.Message = "This client configuration pins " + strings.Join(keyNeed, ", ") + " without ssh-mldsa44-ed25519: it cannot verify a rotated host key or use a hybrid user key."
	}
	f.Fix = "Put mlkem768x25519-sha256 first in KexAlgorithms and add ssh-mldsa44-ed25519 to the pinned key lists, keeping the classical algorithms for servers that have not moved."
	return f
}

// fixClient rewrites the pinned lists.
func (sc *scanResult) fixClient(ed *editor, ep finding.Endpoint, fc stack.FixContext) (*stack.Change, error) {
	var s *source
	for _, x := range sc.sources {
		if !x.server && finding.MakeID("openssh", x.rel, x.embedded+"\x00client") == ep.ID {
			s = x
		}
	}
	if s == nil {
		return nil, fmt.Errorf("openssh: client configuration %s not found in the working copy", ep.File)
	}
	pins, _ := sc.clientPins(s)
	needs := clientNeeds(pins)
	for _, p := range pins {
		if p.d.Templated && p.lists == nil {
			return nil, &stack.Unresolved{File: s.rel, Line: p.d.Line, Expr: p.d.Value, Reason: p.d.Name + " comes from a template expression"}
		}
	}
	if len(needs) == 0 {
		return nil, &stack.NoChange{Reason: "every pinned list already lets the client use the hybrids"}
	}
	// The client's version decides whether the new names may be written.
	ro := sc.clientRunsOn(s)
	if v, known := versionNumber(ro.Version); known {
		var tooNew []string
		for _, n := range needs {
			if v < n.min {
				tooNew = append(tooNew, fmt.Sprintf("%s (needs OpenSSH %d.%d)", n.keyword, n.min/100, n.min%100))
			}
		}
		if len(tooNew) > 0 {
			reason := fmt.Sprintf("The client that reads %s is OpenSSH %s, from %s. ssh refuses to start when %s names an algorithm it does not know (\"Bad key types\", \"Bad SSH2 KexAlgorithms\"; checked with OpenSSH 9.6p1 and 10.2p1), so the file was left as it is.",
				s.rel, ro.Version, ro.Source, strings.Join(tooNew, " or "))
			tried := []string{"read the client version: " + ro.Source}
			if len(ro.Unknown) > 0 {
				tried = append(tried, "platforms whose OpenSSH is not known: "+strings.Join(ro.Unknown, ", "))
			}
			if shared := sc.sharedWithServer(pins); shared != "" {
				reason += " The same list is used by the server: " + shared + "; an sshd older than 10.6 also refuses to start with ssh-mldsa44-ed25519 in it."
			}
			return nil, &stack.Blocked{Reason: reason, Tried: tried}
		}
	}
	ch := &stack.Change{Summary: "Lets this ssh client negotiate mlkem768x25519-sha256 and accept ssh-mldsa44-ed25519 host and user keys, keeping every classical algorithm it had for servers that have not moved."}
	for _, n := range needs {
		p := n.pin
		if p.lists != nil {
			if err := editClientList(ed, p, n); err != nil {
				return nil, err
			}
			continue
		}
		ed.add(p.s.rel, p.d.ValStart, p.d.ValEnd, n.newValue)
		ed.steps = append(ed.steps, fmt.Sprintf("Set `%s %s` for Host %s in `%s` line %d (was `%s`): %s.", n.keyword, n.newValue, p.host, p.s.rel, p.d.Line, p.d.Value, n.why))
	}
	ch.Notes = append(ch.Notes,
		"The classical algorithms stay in every list: servers that have not moved to OpenSSH 10.6 are still reached (test K4 logs in to OpenSSH 9.6).",
		"ssh-mldsa44-ed25519 is added last in host key lists, where OpenSSH 10.6 puts it by default: the client keeps verifying hosts by the keys it already trusts and learns the new key through UpdateHostKeys while the server still serves the old one (test K5).")
	if ro.Version == "" {
		why := "Nothing in this repository says which OpenSSH reads this file"
		if ro.Source != "" {
			why = "The OpenSSH version of " + ro.Source + " is not known"
		}
		ch.Notes = append(ch.Notes, why+". Every client that reads it must be OpenSSH 10.6 or newer: an older ssh refuses to start when ssh-mldsa44-ed25519 is named (9.9 or newer for mlkem768x25519-sha256 alone)"+liveNote(fc)+".")
	}
	if shared := sc.sharedWithServer(pins); shared != "" {
		ch.Notes = append(ch.Notes, "The edited list is also used by the server: "+shared+". The sshd that reads it must be OpenSSH 10.6 or newer as well.")
	}
	return ch, nil
}

// editClientList changes the Ansible list a templated directive renders.
func editClientList(ed *editor, p clientPin, n clientNeed) error {
	l := p.lists[0]
	if len(p.lists) > 1 && n.keyword != "KexAlgorithms" {
		l = p.lists[len(p.lists)-1]
	}
	data, err := ed.r.Read(l.File)
	if err != nil {
		return err
	}
	var items []string
	if n.keyword == "KexAlgorithms" {
		// The hybrid goes first in the first list; later lists lose it.
		items = append([]string{policy.SSHKexMLKEM}, without(p.lists[0].Items, policy.SSHKexMLKEM)...)
		l = p.lists[0]
	} else {
		items = append([]string{}, l.Items...)
		have := allItems(p.lists)
		for _, x := range strings.Split(n.newValue, ",") {
			if !containsStr(have, x) {
				items = append(items, x)
			}
		}
	}
	if l.inline {
		ed.add(l.File, l.start, l.end, l.render(items))
	} else {
		// Keep the file's own quoting: new items copy the shape of the last line.
		last := strings.TrimRight(string(data[lineStartOffset(data, l.end-1):l.end]), "\n")
		var sb strings.Builder
		for _, it := range items {
			sb.WriteString(strings.Replace(last, l.Items[len(l.Items)-1], it, 1) + "\n")
		}
		ed.add(l.File, l.start, l.end, sb.String())
	}
	ed.steps = append(ed.steps, fmt.Sprintf("Set `%s` to `[%s]` in `%s` line %d (was `[%s]`). `%s` line %d renders it into %s.",
		l.Name, strings.Join(items, ", "), l.File, l.KeyLine, strings.Join(l.Items, ", "), p.s.rel, p.d.Line, n.keyword))
	return nil
}

func allItems(lists []*yamlList) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l.Items...)
	}
	return out
}

func without(list []string, x string) []string {
	var out []string
	for _, s := range list {
		if s != x {
			out = append(out, s)
		}
	}
	return out
}

func lineStartOffset(data []byte, off int) int {
	for off > 0 && data[off-1] != '\n' {
		off--
	}
	return off
}

var hostWordRE = regexp.MustCompile(`^[A-Za-z0-9_.*?-]+$`)

// clientTargets picks a host name for every Host block that pins an
// algorithm list, so the test client reads the same block.
func clientTargets(pins []clientPin) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pins {
		name := ""
		if p.host == "*" {
			name = "pledge-test.example"
		} else if strings.HasPrefix(p.d.Block, "Host ") {
			for _, pat := range strings.Fields(p.host) {
				if strings.HasPrefix(pat, "!") || !hostWordRE.MatchString(pat) {
					continue
				}
				name = strings.NewReplacer("*", "pledge-test", "?", "x").Replace(pat)
				break
			}
		}
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		out = []string{"pledge-test.example"}
	}
	return out
}

// clientRig runs the real OpenSSH client with the configuration.
func (sc *scanResult) clientRig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	var s *source
	for _, x := range sc.sources {
		if !x.server && finding.MakeID("openssh", x.rel, x.embedded+"\x00client") == ep.ID {
			s = x
		}
	}
	if s == nil {
		return nil, fmt.Errorf("openssh: client configuration %s not found in the working copy", ep.File)
	}
	pins, _ := sc.clientPins(s)
	img := images.Default
	versionNote := ""
	switch ep.StackVersion {
	case "9.6p1":
		img = images.OpenSSH96
	case "10.2p1":
		img = images.OpenSSH102
	case "10.6p2", "":
	default:
		versionNote = " The client that reads this file is OpenSSH " + ep.StackVersion + " (" + ep.Attrs["client_version_source"] + "); no stock image has that version, so the test ran on " + img + "."
	}
	if t := ep.Attrs["test_image"]; t != "" {
		img = t
	}
	targets := clientTargets(pins)
	start := `#!/bin/sh
# Generated by Pledge for testing only. Never written to the repository.
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
mkdir -p /run/sshd /var/empty
ssh-keygen -A >/dev/null 2>&1
exec "$SSHD" -D -e -f /dev/null -p 22 -o ListenAddress=0.0.0.0
`
	var conf []byte
	note := ""
	if s.embedded == "" && !s.cfg.TemplateLogic {
		data, err := r.Read(s.rel)
		if err != nil {
			return nil, err
		}
		conf = data
		note = "full: the real OpenSSH client in " + img + " ran with " + s.rel + " as written (Include files it names were not mounted)"
	} else {
		var b strings.Builder
		b.WriteString("# Generated by Pledge for testing only. Never written to the repository.\n")
		block := "\x00"
		for _, p := range pins {
			if p.d.Templated && p.lists == nil {
				continue
			}
			if p.d.Block != block {
				block = p.d.Block
				if block != "" {
					b.WriteString(block + "\n")
				}
			}
			b.WriteString("    " + p.d.Name + " " + p.value + "\n")
		}
		conf = []byte(b.String())
		note = "extract: the real OpenSSH client in " + img + " ran with the algorithm lists " + s.rel + " pins, rendered into a minimal ssh_config; the rest of the file was not used"
	}
	shq := func(a string) string { return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'" }
	rig := &stack.Rig{
		Image: img,
		Files: []stack.FileMount{
			{Container: "/pledge/start.sh", Content: []byte(start), Mode: 0o755},
			{Container: sshharness.ClientConfigPath, Content: conf},
			{Container: sshharness.ClientTargetsPath, Content: []byte(strings.Join(targets, "\n") + "\n")},
		},
		Entrypoint: "sh", Cmd: []string{"/pledge/start.sh"}, User: "0", Port: 22, Suite: sshharness.SuiteClient,
		ConfigTest:   []string{"sh", "-c", "ssh -G -F " + sshharness.ClientConfigPath + " " + shq(targets[0]) + " >/dev/null"},
		VersionCmd:   []string{"sh", "-c", "ssh -V 2>&1; true"},
		ParseVersion: parseVersion,
		Notes: []string{note + "." + versionNote,
			"The client logged in to throwaway OpenSSH 10.6p2 and 9.6p1 servers on the test network with throwaway keys made in the containers; the servers this configuration really reaches were not contacted. Host " + strings.Join(targets, ", ") + " selected the Host blocks under test."},
	}
	if path.Base(s.rel) == "config" && strings.Contains(s.rel, ".ssh") {
		rig.Notes = append(rig.Notes, "This is a per-user configuration (~/.ssh/config).")
	}
	return []*stack.Rig{rig}, nil
}
