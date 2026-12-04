package openssh

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "openssh-kex@1.1.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// HybridKeygenType is the ssh-keygen -t name of the hybrid key type.
const HybridKeygenType = "mldsa44-ed25519"

// edit is one byte-range replacement in one file.
type edit struct {
	start, end int
	text       string
}

type editor struct {
	r     *repo.Repo
	edits map[string][]edit
	steps []string
}

func (e *editor) add(file string, start, end int, text string) {
	e.edits[file] = append(e.edits[file], edit{start, end, text})
}

// apply writes every file once, replacing ranges from the end backwards so
// earlier offsets stay valid. Bytes outside the ranges are untouched.
func (e *editor) apply() ([]string, error) {
	var files []string
	for file, eds := range e.edits {
		data, err := e.r.Read(file)
		if err != nil {
			return nil, err
		}
		sort.SliceStable(eds, func(i, j int) bool { return eds[i].start > eds[j].start })
		out := append([]byte{}, data...)
		last := len(data) + 1
		for _, ed := range eds {
			if ed.start < 0 || ed.end < ed.start || ed.end > len(data) || ed.end > last {
				return nil, fmt.Errorf("openssh: overlapping or out-of-range edit in %s", file)
			}
			last = ed.start
			out = append(out[:ed.start], append([]byte(ed.text), out[ed.end:]...)...)
		}
		if string(out) == string(data) {
			continue
		}
		if err := e.r.Write(file, out); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	sort.Strings(files)
	return files, nil
}

// lineEnd returns the offset just past the newline that ends the line
// holding offset, and whether a newline has to be added first.
func lineEnd(data []byte, offset int) (int, string) {
	for i := offset; i < len(data); i++ {
		if data[i] == '\n' {
			return i + 1, ""
		}
	}
	return len(data), "\n"
}

func indentOf(data []byte, d *Directive) string {
	line := string(data[d.Start:d.End])
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// insertionPoint picks where a new global directive goes in a server
// configuration: after the last global algorithm or host key line, else
// before the first Match block, else at the end.
func insertionPoint(s *source, after ...string) (offset int, prefix, indent string) {
	cfg := s.cfg
	var anchor *Directive
	want := map[string]bool{}
	for _, a := range after {
		want[a] = true
	}
	for _, d := range cfg.Dirs {
		if d.Block == "" && want[d.Key] {
			anchor = d
		}
	}
	if anchor != nil {
		off, nl := lineEnd(cfg.Data, anchor.End)
		return off, nl, indentOf(cfg.Data, anchor)
	}
	for _, d := range cfg.Dirs {
		if d.Key == "match" {
			ind := ""
			if len(cfg.Dirs) > 0 {
				ind = indentOf(cfg.Data, cfg.Dirs[0])
			}
			return d.Start, "", ind
		}
	}
	if len(cfg.Dirs) > 0 {
		lastDir := cfg.Dirs[len(cfg.Dirs)-1]
		off, nl := lineEnd(cfg.Data, lastDir.End)
		return off, nl, indentOf(cfg.Data, cfg.Dirs[0])
	}
	return len(cfg.Data), "", ""
}

func readVersion(ep finding.Endpoint, fc stack.FixContext) (version, source string) {
	if rel := ep.Attrs["host_release"]; rel != "" && ep.StackVersion != "" {
		// The file names the release it is installed on. The test container
		// runs a newer sshd, which cannot speak for that host.
		return ep.StackVersion, "what " + rel + " ships; the file's path names that release as its target"
	}
	if fc.Live.StackVersion != "" {
		return fc.Live.StackVersion, "read from the running test container"
	}
	return ep.StackVersion, "from the base image"
}

// Fix implements stack.Fixer.
//
// Key exchange endpoints: precondition OpenSSH 9.9 (read live when
// possible); prerequisite a base image upgrade when the repository controls
// the image; the edit sets KexAlgorithms to the ssh.profile list.
//
// Host key endpoints: the staged rotation. Phase 1 adds a HostKey line for
// the hybrid key and extends pinned algorithm lists, keeping every existing
// key. Phase 2 removes the classical keys; it runs only when the policy
// enables it, phase 1 is already in place, and the compatibility report is
// clean. Private keys are generated on the host: the recipe adds the
// provisioning step where the repository has one and otherwise states the
// manual step. Pledge never writes a private key.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, _ policy.KX, fc stack.FixContext) (*stack.Change, error) {
	pol := fc.Policy
	if pol == nil {
		pol = policy.Default()
	}
	sc := scan(r)
	ed := &editor{r: r, edits: map[string][]edit{}}
	var ch *stack.Change
	var err error
	switch ep.Attrs["kind"] {
	case KindClient:
		ch, err = sc.fixClient(ed, ep, fc)
	case KindKeygen:
		ch, err = fixKeygen(r, ed, ep, fc)
	case KindKeyHolder:
		ch, err = fixHolder(r, ed, ep)
	}
	if ch != nil || err != nil {
		if err != nil {
			return nil, err
		}
		return finishFix(ed, ch)
	}
	u, aspect := sc.find(ep.ID)
	if u == nil {
		return nil, &stack.Blocked{Reason: "This finding is an inventory entry; there is no server configuration to change."}
	}
	if ep.Templated && ep.Attrs["via"] == "" {
		return nil, &stack.Unresolved{File: ep.File, Line: ep.Line, Expr: ep.GroupsRaw, Reason: "the setting is produced by template code"}
	}
	if aspect == "kex" {
		ch, err = sc.fixKex(ed, u, ep, pol, fc)
	} else {
		ch, err = sc.fixHostKeys(ed, u, ep, pol, fc)
	}
	if err != nil {
		return nil, err
	}
	return finishFix(ed, ch)
}

func finishFix(ed *editor, ch *stack.Change) (*stack.Change, error) {
	files, err := ed.apply()
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	ch.Files, ch.Steps = files, ed.steps
	return ch, nil
}

// upgradeImage moves the Dockerfile's base image when a newer one is known
// to ship an OpenSSH of at least min (major*100+minor).
func (sc *scanResult) upgradeImage(ed *editor, u *unit, version, source string, min int, what string) (string, error) {
	need := fmt.Sprintf("%d.%d", min/100, min%100)
	reason := fmt.Sprintf("sshd is OpenSSH %s (%s), which has no %s; that needs OpenSSH %s or newer.", version, source, what, need)
	if u.df == nil {
		return "", &stack.Blocked{Reason: reason + " No Dockerfile in this repository controls the image sshd runs in.",
			Tried: []string{"looked for a Dockerfile that ships " + u.root.rel}}
	}
	st, _ := u.df.Final()
	next, ok := image.Upgrade(st.Image)
	nextVersion := OpenSSHOfImage(next)
	if n, known := versionNumber(nextVersion); !ok || !known || n < min {
		tried := "looked for a newer tag of " + st.Image + " that ships OpenSSH " + need
		if ok && known {
			tried += fmt.Sprintf("; the newest known, %s, ships OpenSSH %s", next, nextVersion)
		}
		return "", &stack.Blocked{Reason: reason + " No base image Pledge knows ships it yet.", Tried: []string{tried}}
	}
	ed.add(u.df.Path, st.Start, st.End, next)
	ed.steps = append(ed.steps, fmt.Sprintf("Moved the base image in `%s` from `%s` to `%s`, because OpenSSH %s has no %s.", u.df.Path, st.Image, next, version, what))
	return fmt.Sprintf("The base image changes from %s to %s (OpenSSH %s). Review any packages your image installs on top of it.", st.Image, next, nextVersion), nil
}

func (sc *scanResult) fixKex(ed *editor, u *unit, ep finding.Endpoint, pol *policy.Policy, fc stack.FixContext) (*stack.Change, error) {
	want := pol.SSH.Kex()
	list := strings.Join(want, ",")
	ch := &stack.Change{Summary: fmt.Sprintf("Sets sshd key exchange to %s under the %s profile.", list, pol.SSH.Profile)}

	version, vsource := readVersion(ep, fc)
	if v, known := versionNumber(version); known && v < policy.SSHMinKex {
		note, err := sc.upgradeImage(ed, u, version, vsource, policy.SSHMinKex, "mlkem768x25519-sha256")
		if err != nil {
			return nil, err
		}
		ch.Notes = append(ch.Notes, note)
	}

	s, d := u.effective("kexalgorithms")
	switch {
	case d != nil && d.Templated:
		lists := sc.resolveLists(s.rel, d.Value)
		if lists == nil {
			return nil, &stack.Unresolved{File: s.rel, Line: d.Line, Expr: d.Value, Reason: "KexAlgorithms comes from a template expression"}
		}
		// The first list becomes the profile's list; lists appended to it
		// keep only what the profile allows.
		for i, l := range lists {
			var items []string
			if i == 0 {
				items = want
			} else {
				for _, it := range l.Items {
					if pol.SSH.AllowsKex(it) && !containsStr(want, it) {
						items = append(items, it)
					}
				}
			}
			if strings.Join(items, ",") == strings.Join(l.Items, ",") {
				continue
			}
			if !l.inline && len(items) == 0 {
				return nil, &stack.Blocked{Reason: fmt.Sprintf("`%s` in %s would have to become an empty list, which this recipe does not write in block style.", l.Name, l.File)}
			}
			ed.add(l.File, l.start, l.end, l.render(items))
			ed.steps = append(ed.steps, fmt.Sprintf("Set `%s` to `[%s]` in `%s` line %d (was `[%s]`). `%s` line %d renders it into KexAlgorithms.",
				l.Name, strings.Join(items, ", "), l.File, l.KeyLine, strings.Join(l.Items, ", "), s.rel, d.Line))
		}
	case d != nil:
		if d.Value != list {
			ed.add(s.rel, d.ValStart, d.ValEnd, list)
			ed.steps = append(ed.steps, fmt.Sprintf("Set `KexAlgorithms %s` in `%s` line %d (was `%s`).", list, s.rel, d.Line, d.Value))
		}
	default:
		if templateMentions(u.root, "KexAlgorithms") {
			return nil, &stack.Unresolved{File: u.root.rel, Line: 1, Expr: "KexAlgorithms", Reason: "KexAlgorithms is produced by template code"}
		}
		off, nl, indent := insertionPoint(u.root, "ciphers", "macs", "hostkeyalgorithms", "hostkey")
		ed.add(u.root.rel, off, off, nl+indent+"KexAlgorithms "+list+"\n")
		ed.steps = append(ed.steps, fmt.Sprintf("Added `KexAlgorithms %s` to `%s`; it was not set, and the defaults keep classical methods.", list, u.root.rel))
	}

	if u.df == nil {
		ch.Notes = append(ch.Notes, "Every host that reads this file must run OpenSSH 9.9 or newer: an older sshd does not know mlkem768x25519-sha256 and refuses to start (\"Bad SSH2 KexAlgorithms\"). Nothing in this repository says which version the hosts run"+liveNote(fc)+".")
	}
	// Who stops connecting: clients that got through before and are refused now.
	if t, ok := fc.Baseline.Test("S2"); ok {
		for _, c := range t.Cases {
			if strings.HasPrefix(c.Observed, "connected") && c.Expected == "refused" {
				ch.Affected = append(ch.Affected, fmt.Sprintf("Clients that offer %s are refused under the %s profile.", c.Client, pol.SSH.Profile))
			}
		}
	}
	return ch, nil
}

func liveNote(fc stack.FixContext) string {
	if fc.Live.StackVersion != "" {
		return "; the test ran on OpenSSH " + fc.Live.StackVersion
	}
	return ""
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// extendAlgorithms adds the hybrid name to a pinned algorithm list.
func extendAlgorithms(ed *editor, u *unit, keyword, display string) {
	s, d := u.effective(keyword)
	if d == nil || d.Templated {
		return
	}
	mod, names := SplitList(d.Value)
	if hasHybrid(names) || mod == "-" || mod == "^" {
		return
	}
	value := sshprobe.HostKeyMLDSA44Ed25519 + "," + d.Value
	if mod == "+" {
		value = d.Value + "," + sshprobe.HostKeyMLDSA44Ed25519
	}
	ed.add(s.rel, d.ValStart, d.ValEnd, value)
	ed.steps = append(ed.steps, fmt.Sprintf("Added `ssh-mldsa44-ed25519` to `%s` in `%s` line %d; every algorithm already listed is kept.", display, s.rel, d.Line))
}

func (sc *scanResult) fixHostKeys(ed *editor, u *unit, ep finding.Endpoint, pol *policy.Policy, fc stack.FixContext) (*stack.Change, error) {
	if !pol.SSH.Rotate() {
		return nil, &stack.Blocked{Reason: "Host key rotation is switched off in the policy (ssh.rotate_host_keys)."}
	}
	now := sc.hostKeyEndpoint(u)
	st := hostKeys(now)
	if st.hybridKey && st.algsHybrid && !st.pubkeyHybrid {
		// The hybrid host key is in place; user keys of the same type are
		// still refused. Extend the pinned list, keep everything in it.
		version, vsource := readVersion(ep, fc)
		if v, known := versionNumber(version); known && v < policy.SSHMinHostKey {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("sshd is OpenSSH %s (%s), which refuses ssh-mldsa44-ed25519 in PubkeyAcceptedAlgorithms (\"Bad key types\").", version, vsource)}
		}
		extendAlgorithms(ed, u, "pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms")
		extendAlgorithms(ed, u, "pubkeyacceptedkeytypes", "PubkeyAcceptedKeyTypes")
		if len(ed.edits) == 0 {
			return nil, &stack.Unresolved{File: ep.File, Line: ep.Line, Expr: st.pubkeyPinned, Reason: "PubkeyAcceptedAlgorithms comes from a template expression"}
		}
		return &stack.Change{Summary: "Lets users log in with ssh-mldsa44-ed25519 keys: adds the type to the pinned PubkeyAcceptedAlgorithms, keeping every algorithm already listed.",
			Notes: []string{"The host key rotation was already in place; only the list of user key types sshd accepts changes."}}, nil
	}
	if st.hybridKey && st.algsHybrid {
		if !pol.SSH.RemoveOldHostKeys {
			return nil, &stack.NoChange{Reason: "the hybrid host key is already configured; removing the old keys is a separate change (ssh.remove_old_host_keys)"}
		}
		return sc.removeOldHostKeys(ed, u)
	}

	// Phase 1: add the hybrid key, keep everything else.
	version, vsource := readVersion(ep, fc)
	if v, known := versionNumber(version); known && v < policy.SSHMinHostKey {
		reason := fmt.Sprintf("sshd is OpenSSH %s (%s). ssh-mldsa44-ed25519 host keys need OpenSSH 10.6 or newer on both ends, and an older sshd refuses to start when the name appears in its configuration.", version, vsource)
		if v >= 1004 {
			reason += " OpenSSH 10.4 and 10.5 only have an experimental @openssh.com variant; keys made with it must be regenerated."
		}
		tried := []string{"read the sshd version: OpenSSH " + version}
		if u.df != nil {
			if stg, ok := u.df.Final(); ok {
				if next, ok := image.Upgrade(stg.Image); ok {
					tried = append(tried, fmt.Sprintf("looked for a base image upgrade: %s ships OpenSSH %s", next, orUnknown(OpenSSHOfImage(next))))
				} else {
					tried = append(tried, "looked for a newer tag of "+stg.Image+" that ships OpenSSH 10.6")
				}
			}
		}
		return nil, &stack.Blocked{Reason: reason + " The existing host keys were left as they are.", Tried: tried}
	}

	ch := &stack.Change{Summary: "Adds an ssh-mldsa44-ed25519 host key next to the existing host keys (phase 1 of the staged rotation)."}
	keyPath := "/etc/ssh/ssh_host_" + HybridHostKeyType + "_key"
	all := u.all("hostkey")
	switch {
	case len(all) == 0:
		if templateMentions(u.root, "HostKey") {
			return nil, &stack.Unresolved{File: u.root.rel, Line: 1, Expr: "HostKey", Reason: "HostKey lines are produced by template code"}
		}
		// No HostKey line: sshd uses its built-in defaults, and an explicit
		// line would switch them off. Name the classical defaults too, so
		// the same keys keep being loaded on every OpenSSH version.
		off, nl, indent := insertionPoint(u.root, "hostkeyalgorithms", "port", "listenaddress", "addressfamily")
		var sb strings.Builder
		sb.WriteString(nl)
		for _, t := range []string{"rsa", "ecdsa", "ed25519", HybridHostKeyType} {
			sb.WriteString(indent + "HostKey /etc/ssh/ssh_host_" + t + "_key\n")
		}
		ed.add(u.root.rel, off, off, sb.String())
		ed.steps = append(ed.steps, fmt.Sprintf("Added explicit `HostKey` lines to `%s`: the three default classical keys sshd was loading implicitly, and `%s`.", u.root.rel, keyPath))
	default:
		last := all[len(all)-1]
		if last.d.Templated {
			list := sc.resolveLoopList(last.s, last.d)
			if list == nil || list.inline {
				return nil, &stack.Unresolved{File: last.s.rel, Line: last.d.Line, Expr: last.d.Value, Reason: "HostKey comes from a template expression"}
			}
			if len(list.Items) > 0 {
				keyPath = path.Join(path.Dir(list.Items[len(list.Items)-1]), path.Base(keyPath))
			}
			ed.add(list.File, list.end, list.end, list.indent+"- "+keyPath+"\n")
			ed.steps = append(ed.steps, fmt.Sprintf("Added `%s` to `%s` in `%s`; `%s` renders one HostKey line per entry. The existing entries are kept.", keyPath, list.Name, list.File, last.s.rel))
		} else {
			if dir := path.Dir(strings.Trim(last.d.Value, `"`)); dir != "." {
				keyPath = path.Join(dir, path.Base(keyPath))
			}
			off, nl := lineEnd(last.s.cfg.Data, last.d.End)
			ed.add(last.s.rel, off, off, nl+indentOf(last.s.cfg.Data, last.d)+"HostKey "+keyPath+"\n")
			ed.steps = append(ed.steps, fmt.Sprintf("Added `HostKey %s` to `%s` after line %d. Every existing HostKey line is kept.", keyPath, last.s.rel, last.d.Line))
		}
	}
	extendAlgorithms(ed, u, "hostkeyalgorithms", "HostKeyAlgorithms")
	extendAlgorithms(ed, u, "pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms")
	extendAlgorithms(ed, u, "pubkeyacceptedkeytypes", "PubkeyAcceptedKeyTypes")

	ch.Notes = append(ch.Notes, sc.provision(ed, u, keyPath)...)
	ch.Notes = append(ch.Notes,
		"This is phase 1 of a staged rotation: a key is added and nothing is removed, so existing known_hosts entries stay valid. Clients with UpdateHostKeys (the default since OpenSSH 8.5) learn the new key on their next connection.",
		"Phase 2, removing the classical host keys, is a separate later change. It needs ssh.remove_old_host_keys in the policy and a clean compatibility report.",
		"Pledge never generates, reads or stores private keys. The tests used throwaway keys created inside the test container.")
	if u.df == nil {
		ch.Notes = append(ch.Notes, "Every host that reads this file must run OpenSSH 10.6 or newer; an older sshd refuses to start when ssh-mldsa44-ed25519 appears in an algorithm list. Nothing in this repository says which version the hosts run"+liveNote(fc)+".")
	}
	return ch, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown version"
	}
	return s
}

// provision adds the step that creates the private key on the host, where
// the repository has a place for it, and returns notes for the reviewer.
func (sc *scanResult) provision(ed *editor, u *unit, keyPath string) []string {
	keygen := fmt.Sprintf(`ssh-keygen -q -t %s -N "" -f %s`, HybridKeygenType, keyPath)
	manual := "Generate the new host key on each host: `" + keygen + "`. Until the file exists sshd logs \"Unable to load host key\" and keeps serving the existing keys."
	// A Dockerfile that already creates host keys at build time.
	if u.df != nil {
		text := string(u.df.Data)
		switch {
		case strings.Contains(text, "ssh-keygen -A"):
			return []string{"`" + u.df.Path + "` runs `ssh-keygen -A`, which also creates the ssh-mldsa44-ed25519 host key on OpenSSH 10.6 or newer; no provisioning step was added."}
		case strings.Contains(text, "ssh-keygen"):
			// After the instruction (with its continuation lines) that holds the last ssh-keygen.
			pos := strings.LastIndex(text, "ssh-keygen")
			for pos < len(text) {
				nl := strings.IndexByte(text[pos:], '\n')
				if nl < 0 {
					pos = len(text)
					break
				}
				line := strings.TrimSpace(text[pos : pos+nl])
				pos += nl + 1
				// A comment line inside a continued instruction does
				// not end it.
				if !strings.HasSuffix(line, `\`) && !strings.HasPrefix(line, "#") {
					break
				}
			}
			prefix := ""
			if pos == len(text) && !strings.HasSuffix(text, "\n") {
				prefix = "\n"
			}
			ed.add(u.df.Path, pos, pos, prefix+"RUN "+keygen+"\n")
			ed.steps = append(ed.steps, fmt.Sprintf("Added `RUN %s` to `%s`, next to where the image creates its other host keys. The key is generated during the image build, not stored in the repository.", keygen, u.df.Path))
			return nil
		}
		return []string{"`" + u.df.Path + "` does not create host keys at build time, so no build step was added. " + manual}
	}
	// An Ansible role: add a task.
	if tpl := u.root.rel; strings.Contains(tpl, "/templates/") || strings.HasPrefix(tpl, "templates/") {
		role := path.Dir(tpl)
		for path.Base(role) != "templates" && role != "." {
			role = path.Dir(role)
		}
		tasks := path.Join(path.Dir(role), "tasks/main.yml")
		if data, err := sc.r.Read(tasks); err == nil {
			prefix := "\n"
			if !strings.HasSuffix(string(data), "\n") {
				prefix = "\n\n"
			}
			task := prefix + "- name: Generate the ssh-mldsa44-ed25519 host key (the private key is created on the host and never leaves it)\n" +
				"  command: ssh-keygen -q -t " + HybridKeygenType + " -N \"\" -f " + keyPath + "\n" +
				"  args:\n    creates: " + keyPath + "\n"
			ed.add(tasks, len(data), len(data), task)
			ed.steps = append(ed.steps, fmt.Sprintf("Added a task to `%s` that generates the new host key on the host if it does not exist.", tasks))
			return []string{"The new task runs after the tasks already in `" + tasks + "`. On the first run sshd may be restarted before the key exists; it then logs \"Unable to load host key\", keeps serving the existing keys, and loads the new key on its next restart."}
		}
	}
	return []string{manual}
}

// removeOldHostKeys is phase 2. It refuses to run while the compatibility
// report lists a host or client that cannot accept the hybrid key type.
func (sc *scanResult) removeOldHostKeys(ed *editor, u *unit) (*stack.Change, error) {
	rep := CompatReport(sc.r, nil)
	if blockers := rep.Blockers(); len(blockers) > 0 {
		var tried []string
		for _, b := range blockers {
			tried = append(tried, fmt.Sprintf("%s %s (%s) cannot accept %s yet: %s", b.Kind, b.Name, b.Source, strings.Join(b.Cannot, ", "), b.Why))
		}
		return nil, &stack.Blocked{Reason: fmt.Sprintf("The compatibility report lists %d host(s) or client(s) that cannot accept ssh-mldsa44-ed25519 yet, so the old host keys stay.", len(blockers)), Tried: tried}
	}
	ch := &stack.Change{Summary: "Removes the classical host keys (phase 2 of the staged rotation); the ssh-mldsa44-ed25519 host key stays."}
	removed := 0
	for _, l := range u.all("hostkey") {
		if l.d.Templated {
			list := sc.resolveLoopList(l.s, l.d)
			if list == nil || list.inline {
				return nil, &stack.Unresolved{File: l.s.rel, Line: l.d.Line, Expr: l.d.Value, Reason: "HostKey comes from a template expression"}
			}
			var keep []string
			for _, it := range list.Items {
				if HostKeyTypeOfPath(it) == HybridHostKeyType {
					keep = append(keep, it)
				}
			}
			if len(keep) != len(list.Items) {
				ed.add(list.File, list.start, list.end, list.render(keep))
				ed.steps = append(ed.steps, fmt.Sprintf("Removed the classical host keys from `%s` in `%s`.", list.Name, list.File))
				removed += len(list.Items) - len(keep)
			}
			continue
		}
		if HostKeyTypeOfPath(l.d.Value) == HybridHostKeyType {
			continue
		}
		end, _ := lineEnd(l.s.cfg.Data, l.d.End)
		ed.add(l.s.rel, l.d.Start, end, "")
		ed.steps = append(ed.steps, fmt.Sprintf("Removed `HostKey %s` from `%s` line %d.", l.d.Value, l.s.rel, l.d.Line))
		removed++
	}
	if s, d := u.effective("hostkeyalgorithms"); d != nil && !d.Templated {
		if mod, names := SplitList(d.Value); mod == "" {
			var keep []string
			for _, n := range names {
				if sshprobe.IsHybridHostKey(n) {
					keep = append(keep, n)
				}
			}
			if len(keep) != len(names) {
				ed.add(s.rel, d.ValStart, d.ValEnd, strings.Join(keep, ","))
				ed.steps = append(ed.steps, fmt.Sprintf("Set `HostKeyAlgorithms %s` in `%s` line %d (was `%s`).", strings.Join(keep, ","), s.rel, d.Line, d.Value))
			}
		}
	}
	ch.Affected = append(ch.Affected, "Clients older than OpenSSH 10.6, and any client that has not learned the new host key, can no longer verify this host.")
	ch.Notes = append(ch.Notes,
		"The compatibility report built from this repository is clean, and it only covers what the repository shows. Check clients configured elsewhere before merging.",
		"The old key files stay on the hosts; this change only stops sshd from loading them.")
	for _, unk := range rep.Unknown {
		ch.Notes = append(ch.Notes, "Not determined by the compatibility report: "+unk)
	}
	if removed == 0 {
		return nil, &stack.Blocked{Reason: "The configuration names no classical host key to remove.",
			Tried: []string{"looked for HostKey lines other than the ssh-mldsa44-ed25519 key in " + u.root.rel}}
	}
	return ch, nil
}
