package openssh

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshcompat"
	"github.com/pledge-dev/pledge/internal/sshharness"
	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
)

// Authorized keys, staged per key holder. Pledge never has, and never
// makes, a person's private key. Phase one is therefore a blocker that tells
// each holder what to replace and how; phase two, removing the classical
// keys, is proposed once the holder's ssh-mldsa44-ed25519 key is committed
// beside them, and only when no sshd in the repository is too old for it.

// authKey is one key line in a list that grants access.
type authKey struct {
	rel, embedded, source string
	line                  int
	start, end            int // byte range of the line, newline included; -1 when it cannot be removed alone
	options               string
	key                   sshprobe.PublicKey
	comment               string
	holder                string
	// Ansible authorized_key task holding just this key: removal sets
	// state: absent instead of deleting a line.
	taskStateStart, taskStateEnd int
	taskStateInsert              int
	taskStateText                string
	isTask                       bool
}

func (k authKey) hybrid() bool { return sshprobe.IsHybridHostKey(k.key.Type) }

func (k authKey) tag() string {
	sum := sha256.Sum256([]byte(k.key.Fingerprint + k.key.Type))
	return hex.EncodeToString(sum[:6])
}

var accountPathRE = regexp.MustCompile(`(?:^|/)(?:users|home)/([^/]+)/(?:\.ssh/)?authorized_keys[^/]*$|(?:^|/)([^/.][^/]*)/\.ssh/authorized_keys[^/]*$`)

// holderOf names who a key belongs to: the account a per-user file is for,
// else the part of the key's comment before "@".
func holderOf(rel, comment string, line int) string {
	if m := accountPathRE.FindStringSubmatch(rel); m != nil {
		return "account " + m[1] + m[2]
	}
	if c := strings.TrimSpace(comment); c != "" {
		local, _, _ := strings.Cut(strings.Fields(c)[0], "@")
		if local != "" {
			return local
		}
		return c
	}
	return fmt.Sprintf("key at line %d", line)
}

func parseKeyText(text string) (sshprobe.PublicKey, string, string, bool) {
	k, comment, before, ok := keyLine(strings.TrimSpace(text))
	return k, comment, before, ok
}

// authorizedKeys lists the keys in authorized_keys files and in YAML that
// grants access (cloud-init ssh_authorized_keys, Ansible variables named
// for authorized keys, Ansible authorized_key tasks with a literal key).
func authorizedKeys(r *repo.Repo) []authKey {
	var out []authKey
	for _, rel := range r.Files() {
		base := strings.ToLower(path.Base(rel))
		lower := strings.ToLower(rel)
		isAuth := strings.HasPrefix(base, "authorized_keys")
		isYAML := strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") || strings.Contains(base, "user-data") || strings.Contains(base, "cloud-config")
		if !(isAuth || isYAML) || docExtRE.MatchString(lower) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		if isAuth && !isYAML {
			for i, text := range strings.Split(string(data), "\n") {
				if t := strings.TrimSpace(text); t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				k, comment, before, ok := parseKeyText(text)
				if !ok {
					continue
				}
				out = append(out, authKey{rel: rel, source: "authorized_keys", line: i + 1, start: lineStartOf(data, i+1), end: lineStartOf(data, i+2),
					options: before, key: k, comment: comment, holder: holderOf(rel, comment, i+1)})
			}
			continue
		}
		if !bytes.Contains(data, []byte("AAAA")) || !bytes.Contains(bytes.ToLower(data), []byte("authorized")) {
			continue
		}
		out = append(out, yamlAuthorizedKeys(rel, data)...)
	}
	return out
}

func yamlAuthorizedKeys(rel string, data []byte) []authKey {
	var out []authKey
	lines := strings.Split(string(data), "\n")
	fileLine := func(n int) string {
		if n >= 1 && n <= len(lines) {
			return lines[n-1]
		}
		return ""
	}
	account := ""
	add := func(label, source string, n *yaml.Node, item bool) {
		if n.Kind != yaml.ScalarNode || strings.Contains(n.Value, "{{") {
			return
		}
		first := n.Line
		block := n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
		if block {
			first++
		}
		for i, text := range strings.Split(strings.TrimRight(n.Value, "\n"), "\n") {
			k, comment, before, ok := parseKeyText(text)
			if !ok {
				continue
			}
			line := first + i
			ak := authKey{rel: rel, embedded: label, source: source, line: line, start: -1, end: -1, options: before, key: k, comment: comment, holder: holderOf(rel, comment, line)}
			if strings.TrimSpace(comment) == "" && account != "" && !strings.HasPrefix(ak.holder, "account ") {
				ak.holder = "account " + account
			}
			// A line can be deleted by itself when it holds only this key:
			// a line of a literal block, or a sequence item ("- key").
			fl := strings.TrimSpace(fileLine(line))
			body := strings.Trim(strings.TrimSpace(strings.TrimPrefix(fl, "-")), `"'`)
			if (n.Style&yaml.LiteralStyle != 0 && fl == strings.TrimSpace(text)) || (item && strings.HasPrefix(fl, "- ") && body == strings.TrimSpace(text)) {
				ak.start, ak.end = lineStartOf(data, line), lineStartOf(data, line+1)
			}
			out = append(out, ak)
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		walkYAML(&doc, func(m *yaml.Node) {
			account = mappingScalar(m, "user", "user_name", "username")
			for i := 0; i+1 < len(m.Content); i += 2 {
				k, v := m.Content[i], m.Content[i+1]
				name := k.Value
				switch {
				case (name == "authorized_key" || name == "ansible.posix.authorized_key" || name == "ansible.builtin.authorized_key") && v.Kind == yaml.MappingNode:
					var keyNode, stateNode, stateKey *yaml.Node
					indent := 0
					for j := 0; j+1 < len(v.Content); j += 2 {
						if j == 0 {
							indent = v.Content[j].Column - 1
						}
						switch v.Content[j].Value {
						case "key":
							keyNode = v.Content[j+1]
						case "state":
							stateKey, stateNode = v.Content[j], v.Content[j+1]
						}
					}
					if keyNode == nil || keyNode.Kind != yaml.ScalarNode || stateNode != nil && stateNode.Value == "absent" {
						continue
					}
					if u := mappingScalar(v, "user"); u != "" {
						account = u
					}
					before := len(out)
					add("ansible authorized_key", "Ansible authorized_key task", keyNode, false)
					if len(out) == before+1 && keyNode.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
						ak := &out[before]
						ak.isTask = true
						ak.start, ak.end = -1, -1
						if stateNode != nil {
							ak.taskStateStart = lineStartOf(data, stateNode.Line) + stateNode.Column - 1
							ak.taskStateEnd = ak.taskStateStart + len(stateNode.Value)
							_ = stateKey
						} else {
							ak.taskStateStart = -1
							ak.taskStateInsert = lineStartOf(data, lastLine(keyNode)+1)
							ak.taskStateText = strings.Repeat(" ", indent) + "state: absent\n"
						}
					}
				case strings.Contains(strings.ToLower(name), "authorized") && v.Kind == yaml.ScalarNode:
					add(name, "YAML "+name, v, false)
				case strings.Contains(strings.ToLower(name), "authorized") && v.Kind == yaml.SequenceNode:
					src := "YAML " + name
					if name == "ssh_authorized_keys" {
						src = "cloud-init ssh_authorized_keys"
					}
					for _, it := range v.Content {
						if it.Kind == yaml.ScalarNode && it.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
							add(name, src, it, true)
						}
					}
				}
			}
		})
	}
	return out
}

// keyHolder is one holder's keys in one list.
type keyHolder struct {
	rel, embedded, source, holder string
	keys                          []authKey
}

func (h keyHolder) id() string {
	return finding.MakeID("openssh", h.rel, "holder:"+h.embedded+":"+h.holder)
}

func (h keyHolder) split() (classical, hybrid []authKey) {
	for _, k := range h.keys {
		if k.hybrid() {
			hybrid = append(hybrid, k)
		} else {
			classical = append(classical, k)
		}
	}
	return classical, hybrid
}

func keyHolders(r *repo.Repo) []keyHolder {
	byID := map[string]*keyHolder{}
	var order []string
	for _, k := range authorizedKeys(r) {
		h := keyHolder{rel: k.rel, embedded: k.embedded, source: k.source, holder: k.holder}
		id := h.id()
		if byID[id] == nil {
			byID[id] = &h
			order = append(order, id)
		}
		byID[id].keys = append(byID[id].keys, k)
	}
	var out []keyHolder
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

func describeKey(k authKey) string {
	s := fmt.Sprintf("%s %s (%s, line %d)", k.key.Type, k.key.Fingerprint, k.key.Algorithm(), k.line)
	if k.comment != "" {
		s = fmt.Sprintf("%s %s %q (%s, line %d)", k.key.Type, k.key.Fingerprint, k.comment, k.key.Algorithm(), k.line)
	}
	return s
}

func holderEndpoint(h keyHolder) finding.Endpoint {
	classical, hybrid := h.split()
	ep := finding.Endpoint{ID: h.id(), Layer: "ssh", Stack: "openssh", Direction: finding.Inbound, File: h.rel, Line: h.keys[0].line,
		Name: h.holder, Attrs: map[string]string{"kind": KindKeyHolder, "holder": h.holder, "source": h.source,
			"classical": fmt.Sprint(len(classical)), "hybrid": fmt.Sprint(len(hybrid))}}
	if h.embedded != "" {
		ep.Attrs["embedded"] = h.embedded
	}
	var keys []string
	for _, k := range h.keys {
		keys = append(keys, describeKey(k))
		ep.Sources = append(ep.Sources, finding.Source{Role: "authorized_key", File: k.rel, Line: k.line, Text: k.key.Type + " " + k.key.Fingerprint + " " + k.comment})
	}
	ep.Attrs["keys"] = strings.Join(keys, "\n")
	return ep
}

func classifyHolder(f finding.Finding, ep finding.Endpoint) finding.Finding {
	c, hy := ep.Attrs["classical"], ep.Attrs["hybrid"]
	switch {
	case c == "0":
		f.Code, f.Status, f.Message = finding.SSHReady, finding.StatusReady, ep.Attrs["holder"]+" is authorized only with ssh-mldsa44-ed25519 keys here."
	case hy != "0":
		f.Code = finding.SSHUserKeyClassical
		f.Message = fmt.Sprintf("%s has an ssh-mldsa44-ed25519 key here and still %s classical key(s); phase 2 removes the classical ones.", ep.Attrs["holder"], c)
		f.Fix = "Remove the classical keys now that the hybrid key is committed beside them."
	default:
		f.Code = finding.SSHUserKeyClassical
		f.Message = fmt.Sprintf("%s is authorized here only with classical keys (%s).", ep.Attrs["holder"], strings.ReplaceAll(ep.Attrs["keys"], "\n", "; "))
		f.Fix = "The holder generates an ssh-mldsa44-ed25519 key and adds it beside the old one; Pledge then proposes removing the old key."
	}
	return f
}

// tooOldServers lists what in the repository would refuse a hybrid user
// key (see sshcompat.UserKeyBlockers).
func tooOldServers(inv sshcompat.Inventory) (blocking, unknown []string) {
	return sshcompat.UserKeyBlockers(inv)
}

func findHolder(r *repo.Repo, id string) (keyHolder, bool) {
	for _, h := range keyHolders(r) {
		if h.id() == id {
			return h, true
		}
	}
	return keyHolder{}, false
}

func phaseOneSteps(h keyHolder, classical []authKey) string {
	comment := ""
	for _, k := range classical {
		if k.comment != "" {
			comment = k.comment
			break
		}
	}
	gen := "ssh-keygen -t mldsa44-ed25519"
	if comment != "" {
		gen += " -C \"" + comment + "\""
	}
	var list []string
	for _, k := range classical {
		list = append(list, describeKey(k))
	}
	where := "`" + h.rel + "`"
	if h.embedded != "" {
		where += " (" + h.embedded + ")"
	}
	s := fmt.Sprintf("Pledge cannot create %s's new private key: only the holder can. %s is authorized in %s only with classical key(s): %s. Steps for %s: "+
		"(1) with OpenSSH 10.6 or newer, run `%s` (the private key stays on your machine); "+
		"(2) add the new public key to %s beside the old key(s), and once it is deployed confirm that you can log in with it alone: `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_mldsa44_ed25519 <host>`; "+
		"(3) only then remove the old key(s). Pledge proposes that removal itself once the new key is committed here.",
		h.holder, h.holder, where, strings.Join(list, "; "), h.holder, gen, where)
	for _, k := range classical {
		if strings.HasPrefix(k.key.Type, "sk-") {
			s += " Note: " + describeKey(k) + " is a hardware security key; OpenSSH 10.6 has no security-key variant of ssh-mldsa44-ed25519 (`ssh -Q key` lists none), so moving it means giving up the hardware token or keeping this key."
			break
		}
	}
	return s
}

// fixHolder is the staged rotation for one holder.
func fixHolder(r *repo.Repo, ed *editor, ep finding.Endpoint) (*stack.Change, error) {
	h, ok := findHolder(r, ep.ID)
	if !ok {
		return nil, fmt.Errorf("openssh: key holder %s not found in %s", ep.Name, ep.File)
	}
	classical, hybrid := h.split()
	if len(classical) == 0 {
		return nil, &stack.NoChange{Reason: h.holder + " is authorized only with ssh-mldsa44-ed25519 keys"}
	}
	inv := Inventory(r)
	old, unknown := tooOldServers(inv)
	if len(hybrid) == 0 {
		reason := phaseOneSteps(h, classical)
		if len(old) > 0 {
			reason += " These servers in the repository will refuse the new key until they move to OpenSSH 10.6: " + strings.Join(old, "; ") + "."
		}
		var tried []string
		for _, k := range classical {
			tried = append(tried, "classical key to replace: "+describeKey(k))
		}
		return nil, &stack.Blocked{Reason: reason, Tried: tried}
	}
	if len(old) > 0 {
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s has an ssh-mldsa44-ed25519 key committed beside the classical key(s), but %d server(s) in this repository cannot accept it yet, so the classical keys stay: %s.", h.holder, len(old), strings.Join(old, "; ")),
			Tried: []string{"read the sshd configurations and images in the repository"}}
	}
	ch := &stack.Change{Summary: fmt.Sprintf("Removes %s's classical key(s) from %s (phase 2): the ssh-mldsa44-ed25519 key committed beside them stays.", h.holder, h.rel)}
	for _, k := range classical {
		switch {
		case k.isTask && k.taskStateStart >= 0:
			ed.add(k.rel, k.taskStateStart, k.taskStateEnd, "absent")
			ed.steps = append(ed.steps, fmt.Sprintf("Set `state: absent` on the authorized_key task for %s in `%s` line %d, so Ansible removes the key from the hosts.", describeKey(k), k.rel, k.line))
		case k.isTask:
			ed.add(k.rel, k.taskStateInsert, k.taskStateInsert, k.taskStateText)
			ed.steps = append(ed.steps, fmt.Sprintf("Added `state: absent` to the authorized_key task for %s in `%s` line %d, so Ansible removes the key from the hosts.", describeKey(k), k.rel, k.line))
		case k.start >= 0:
			ed.add(k.rel, k.start, k.end, "")
			ed.steps = append(ed.steps, fmt.Sprintf("Removed %s from `%s`.", describeKey(k), k.rel))
		default:
			return nil, &stack.Blocked{Reason: fmt.Sprintf("%s in `%s` shares its line with other content, so it cannot be removed by itself.", describeKey(k), k.rel)}
		}
		ch.Affected = append(ch.Affected, fmt.Sprintf("%s can no longer log in with %s.", h.holder, describeKey(k)))
	}
	ch.Notes = append(ch.Notes,
		"Phase 2 of the staged user key rotation: "+h.holder+" committed an ssh-mldsa44-ed25519 key beside the classical one(s). Merge only once "+h.holder+" has confirmed logging in with the new key.",
		"The proof substituted every public key in the list with a throwaway key of the same type (the holder's private keys are not available to anyone but the holder) and logged in to OpenSSH 10.6p2 with them: the hybrid key's line logs in, the removed lines no longer do.")
	switch {
	case strings.HasPrefix(h.source, "cloud-init"):
		ch.Notes = append(ch.Notes, "cloud-init reads ssh_authorized_keys when an instance is first created: running instances keep the old keys until they are removed there.")
	case h.source == "authorized_keys" || strings.HasPrefix(h.source, "YAML"):
		ch.Notes = append(ch.Notes, "Hosts lose the old key when this list is deployed again; a deployment that only adds keys (Ansible authorized_key without exclusive) leaves it in place.")
	}
	if len(unknown) > 0 {
		ch.Notes = append(ch.Notes, "Nothing in the repository says which OpenSSH reads "+strings.Join(unknown, ", ")+"; it must be 10.6 or newer, or "+h.holder+" is locked out.")
	}
	ch.Notes = append(ch.Notes, "Servers configured outside this repository are not visible here: an sshd older than 10.6 refuses ssh-mldsa44-ed25519 keys.")
	return ch, nil
}

const holderStart = `#!/bin/sh
# Generated by Pledge for testing only. Never written to the repository.
# Every public key in the list is replaced by a throwaway key of the same
# type, made here; the line's options are kept.
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
mkdir -p /run/sshd /var/empty /root/.ssh ` + sshharness.AuthKeysDir + `
chmod 700 /root/.ssh
ssh-keygen -A >/dev/null 2>&1
: > /root/.ssh/authorized_keys
tab=$(printf '\t')
while IFS="$tab" read -r tag role typ bits opts; do
  [ -n "$tag" ] || continue
  k=` + sshharness.AuthKeysDir + `/$tag
  if [ ! -f "$k" ]; then
    case "$typ" in
      ssh-rsa) t=rsa ;;
      ssh-ed25519) t=ed25519 ;;
      ecdsa-sha2-*) t=ecdsa ;;
      ssh-dss) t=dsa ;;
      ssh-mldsa44-ed25519) t=mldsa44-ed25519 ;;
      *) continue ;;
    esac
    b=""
    if [ -n "$bits" ] && [ "$bits" != 0 ]; then b="-b $bits"; fi
    ssh-keygen -q -t $t $b -N "" -C pledge-throwaway -f "$k" >/dev/null 2>&1 || { rm -f "$k" "$k.pub"; continue; }
    chmod 600 "$k"
  fi
  if [ -n "$opts" ]; then printf '%s %s\n' "$opts" "$(cat "$k.pub")"; else cat "$k.pub"; fi >> /root/.ssh/authorized_keys
done < ` + sshharness.AuthKeysManifestPath + `
chmod 600 /root/.ssh/authorized_keys
exec "$SSHD" -D -e -f /dev/null -p 22 -o ListenAddress=0.0.0.0 -o PermitRootLogin=prohibit-password -o PasswordAuthentication=no -o LogLevel=VERBOSE
`

func holderRig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	h, ok := findHolder(r, ep.ID)
	if !ok {
		return nil, fmt.Errorf("openssh: key holder %s not found in %s", ep.Name, ep.File)
	}
	var b strings.Builder
	for _, k := range h.keys {
		role := "classical"
		if k.hybrid() {
			role = "hybrid"
		}
		bits := 0
		if strings.HasPrefix(k.key.Type, "ssh-rsa") || strings.HasPrefix(k.key.Type, "ecdsa-") {
			bits = k.key.Bits
		}
		opts := strings.ReplaceAll(strings.ReplaceAll(k.options, "\t", " "), "\n", " ")
		fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%s\n", k.tag(), role, k.key.Type, bits, opts)
	}
	img := images.Default
	if t := ep.Attrs["test_image"]; t != "" {
		img = t
	}
	rig := &stack.Rig{Image: img,
		Files: []stack.FileMount{{Container: "/pledge/start.sh", Content: []byte(holderStart), Mode: 0o755},
			{Container: sshharness.AuthKeysManifestPath, Content: []byte(b.String())}},
		Entrypoint: "sh", Cmd: []string{"/pledge/start.sh"}, User: "0", Port: 22, Suite: sshharness.SuiteAuthKeys, SessionDir: sessionDir,
		VersionCmd: []string{"sh", "-c", "ssh -V 2>&1; true"}, ParseVersion: parseVersion,
		Notes: []string{fmt.Sprintf("extract: %s's %d key line(s) from %s were installed for root in sshd %s, each public key replaced by a throwaway key of the same type made in the container, with the line's options kept; the suite logged in with the throwaway keys.", h.holder, len(h.keys), h.rel, img),
			"The holder's real keys were not used: nobody but the holder has the private keys. Security-key (sk-) lines cannot be substituted and are judged by whether they are still in the list."}}
	return []*stack.Rig{rig}, nil
}

// mappingScalar returns the first of keys that a mapping sets to a plain
// scalar without template code.
func mappingScalar(m *yaml.Node, keys ...string) string {
	for _, want := range keys {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if v := m.Content[i+1]; m.Content[i].Value == want && v.Kind == yaml.ScalarNode && !strings.Contains(v.Value, "{{") {
				return v.Value
			}
		}
	}
	return ""
}
