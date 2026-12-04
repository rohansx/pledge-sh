package sshcompat_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/sshcompat"
	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/sshtest"
)

func entry(t *testing.T, rep *sshcompat.Report, name string) sshcompat.Entry {
	t.Helper()
	for _, e := range rep.Entries {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no entry %q in %+v", name, rep.Entries)
	return sshcompat.Entry{}
}

func TestEmptyInventoryIsClean(t *testing.T) {
	rep := sshcompat.Build(sshcompat.Inventory{}, sshcompat.Options{})
	if !rep.Clean() || len(rep.Entries) != 0 || len(rep.Probed) != 0 {
		t.Fatalf("%+v", rep)
	}
	if md := rep.Markdown(); !strings.Contains(md, "Nothing found here blocks removing the old host keys.") || !strings.Contains(md, "clients configured elsewhere are not visible") {
		t.Errorf("markdown:\n%s", md)
	}
	raw, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Clean   bool              `json:"clean"`
		Entries []sshcompat.Entry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || !out.Clean || out.Entries == nil {
		t.Errorf("json: %v\n%s", err, raw)
	}
}

func TestStaticRules(t *testing.T) {
	inv := sshcompat.Inventory{
		KnownHosts: []sshcompat.KnownHost{
			{File: "known_hosts", Line: 1, Hosts: "old.example.com", KeyType: "ssh-ed25519"},
			{File: "known_hosts", Line: 2, Hosts: "old.example.com", KeyType: "ssh-rsa"},
			{File: "known_hosts", Line: 3, Hosts: "new.example.com", KeyType: "ssh-ed25519"},
			{File: "known_hosts", Line: 4, Hosts: "new.example.com", KeyType: "ssh-mldsa44-ed25519"},
			{File: "known_hosts", Line: 5, Hosts: "|1|abc=|def=", KeyType: "ecdsa-sha2-nistp256"},
		},
		ClientPins: []sshcompat.ClientPin{
			{File: "ssh_config", Line: 3, Host: "bastion", Keyword: "hostkeyalgorithms", Value: "ssh-ed25519,rsa-sha2-512"},
			{File: "ssh_config", Line: 4, Host: "bastion", Keyword: "kexalgorithms", Value: "curve25519-sha256"},
			{File: "ssh_config", Line: 8, Host: "legacy", Keyword: "kexalgorithms", Value: "sntrup761x25519-sha512@openssh.com,curve25519-sha256"},
			{File: "ssh_config", Line: 12, Host: "plus", Keyword: "hostkeyalgorithms", Value: "+ssh-rsa"},
			{File: "ssh_config", Line: 14, Host: "ok", Keyword: "hostkeyalgorithms", Value: "ssh-mldsa44-ed25519,ssh-ed25519"},
			{File: "ssh_config.j2", Line: 2, Host: "*", Keyword: "kexalgorithms", Value: "{{ kex | join(',') }}"},
			{File: "ssh_config", Line: 16, Host: "keys", Keyword: "pubkeyacceptedalgorithms", Value: "ssh-ed25519"},
		},
		Images: []sshcompat.Image{
			{File: "Dockerfile", Line: 1, Image: "ubuntu:24.04", Version: "9.6p1", Role: "server", Static: true},
			{File: "ci/Dockerfile", Line: 1, Image: "ubuntu:26.04", Version: "10.2p1", Role: "client", Static: true},
			{File: "exp/Dockerfile", Line: 1, Image: "example/ssh:10.5", Version: "10.5p1", Role: "client"},
			{File: "new/Dockerfile", Line: 1, Image: "example/ssh:10.6", Version: "10.6p2", Role: "client"},
			{File: "x/Dockerfile", Line: 2, Image: "example/unknown:1", Role: "client"},
		},
		Servers: []sshcompat.Server{
			{File: "sshd_config", Line: 7, Version: "10.6p2", PubkeyAccepted: "ssh-ed25519,rsa-sha2-512"},
			{File: "other/sshd_config", Line: 1},
		},
		AuthorizedKeys: []sshcompat.AuthorizedKey{
			{File: "authorized_keys", Line: 1, KeyType: "ssh-ed25519", Algorithm: "Ed25519", Comment: "deploy"},
			{File: "authorized_keys", Line: 2, KeyType: "ssh-mldsa44-ed25519", Algorithm: "ML-DSA-44 + Ed25519"},
		},
	}
	rep := sshcompat.Build(inv, sshcompat.Options{})
	if rep.Clean() || len(rep.Probed) != 0 {
		t.Fatal("not clean, nothing probed")
	}

	// known_hosts: only hosts with no hybrid key are listed, and they block.
	old := entry(t, rep, "old.example.com")
	if old.Kind != "host" || !old.Blocking || old.Source != "known_hosts:1" || old.Cannot[0] != sshcompat.HostKey || !strings.Contains(old.Why, "ssh-ed25519, ssh-rsa") || old.Evidence != "static" {
		t.Errorf("%+v", old)
	}
	if e := entry(t, rep, "(hashed host name)"); !e.Blocking || e.Source != "known_hosts:5" {
		t.Errorf("%+v", e)
	}
	for _, e := range rep.Entries {
		if e.Name == "new.example.com" || e.Name == "Host ok" || e.Name == "Host plus" || e.Name == "example/ssh:10.6" {
			t.Errorf("must not be listed: %+v", e)
		}
	}

	// ssh_config pins.
	var bastion []sshcompat.Entry
	for _, e := range rep.Entries {
		if e.Name == "Host bastion" {
			bastion = append(bastion, e)
		}
	}
	if len(bastion) != 2 || !bastion[0].Blocking || bastion[0].Cannot[0] != sshcompat.HostKey || bastion[1].Blocking || bastion[1].Cannot[0] != sshcompat.Kex || !strings.Contains(bastion[1].Why, "no post-quantum hybrid") {
		t.Errorf("bastion: %+v", bastion)
	}
	if e := entry(t, rep, "Host legacy"); e.Blocking || !strings.Contains(e.Why, "older sntrup761 hybrid") {
		t.Errorf("%+v", e)
	}
	if e := entry(t, rep, "Host keys"); e.Blocking || !strings.Contains(e.Why, "will not offer") {
		t.Errorf("%+v", e)
	}

	// Images: what each version lacks.
	if e := entry(t, rep, "ubuntu:24.04"); e.Kind != "host" || strings.Join(e.Cannot, ",") != sshcompat.HostKey+","+sshcompat.Kex || !strings.Contains(e.Why, "image table, not read from a running binary") {
		t.Errorf("%+v", e)
	}
	if e := entry(t, rep, "ubuntu:26.04"); e.Kind != "client" || strings.Join(e.Cannot, ",") != sshcompat.HostKey {
		t.Errorf("%+v", e)
	}
	if e := entry(t, rep, "example/ssh:10.5"); !strings.Contains(e.Why, "experimental @openssh.com variant") || !strings.Contains(e.Why, "must be regenerated") || strings.Contains(e.Why, "image table") {
		t.Errorf("%+v", e)
	}

	// A server that pins PubkeyAcceptedAlgorithms without the hybrid.
	if e := entry(t, rep, "sshd_config"); e.Kind != "host" || e.Blocking || e.Source != "sshd_config:7" {
		t.Errorf("%+v", e)
	}

	// Classical user keys are listed apart; they do not block.
	if len(rep.UserKeys) != 1 || rep.UserKeys[0].KeyType != "ssh-ed25519" || rep.UserKeys[0].Source != "authorized_keys:1" {
		t.Errorf("user keys %+v", rep.UserKeys)
	}

	// What could not be determined is said, not guessed.
	unknown := strings.Join(rep.Unknown, "\n")
	for _, want := range []string{"ssh_config.j2:2: kexalgorithms for Host * comes from a template", "x/Dockerfile:2: the OpenSSH version of image example/unknown:1 is not known", "other/sshd_config:1: nothing in the repository says which OpenSSH version"} {
		if !strings.Contains(unknown, want) {
			t.Errorf("unknown lacks %q:\n%s", want, unknown)
		}
	}
	if len(rep.Blockers()) != 6 {
		t.Errorf("blockers: %+v", rep.Blockers())
	}

	md := rep.Markdown()
	for _, want := range []string{"**6 host(s) or client(s) block removing the old host keys.**", "## Hosts", "## Clients", "## User keys still classical", "## Not determined",
		"| old.example.com | ssh-mldsa44-ed25519 |", "known_hosts:1 (static) | yes |", "| ssh-ed25519 | Ed25519 | deploy | authorized_keys:1 |", "Pledge never creates private keys"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	raw, _ := rep.JSON()
	var out struct {
		Clean   bool `json:"clean"`
		Entries []struct {
			Name   string   `json:"name"`
			Cannot []string `json:"cannot_accept"`
			Blocks bool     `json:"blocks_old_key_removal"`
		} `json:"entries"`
		UserKeys []map[string]any `json:"classical_user_keys"`
		Unknown  []string         `json:"unknown"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Clean || len(out.Entries) != len(rep.Entries) || len(out.UserKeys) != 1 || len(out.Unknown) != len(rep.Unknown) {
		t.Errorf("json: %v\n%s", err, raw)
	}
}

// No address, no connection: the probe function must never be called.
func TestProbeOnlyOnRequest(t *testing.T) {
	calls := 0
	probe := func(addr string, spec sshprobe.Spec) (sshprobe.Result, error) {
		calls++
		switch addr {
		case "old:22":
			return sshprobe.Result{Banner: "SSH-2.0-OpenSSH_9.6p1", ServerKex: []string{"curve25519-sha256"}, ServerHostKey: []string{"ssh-ed25519"}}, nil
		case "mid:22":
			return sshprobe.Result{Banner: "SSH-2.0-OpenSSH_10.2", ServerKex: []string{"mlkem768x25519-sha256"}, ServerHostKey: []string{"ssh-ed25519"}}, nil
		case "new:22":
			return sshprobe.Result{Banner: "SSH-2.0-OpenSSH_10.6", ServerKex: []string{"mlkem768x25519-sha256"}, ServerHostKey: []string{"ssh-ed25519", "ssh-mldsa44-ed25519"}}, nil
		}
		return sshprobe.Result{}, errors.New("connection refused")
	}
	inv := sshcompat.Inventory{KnownHosts: []sshcompat.KnownHost{{File: "known_hosts", Line: 1, Hosts: "h", KeyType: "ssh-mldsa44-ed25519"}}}
	if rep := sshcompat.Build(inv, sshcompat.Options{ProbeFunc: probe}); calls != 0 || !rep.Clean() {
		t.Fatalf("probed without being asked: %d calls", calls)
	}
	rep := sshcompat.Build(inv, sshcompat.Options{ProbeFunc: probe, Probe: []string{"old:22", "mid:22", "new:22", "down:22"}})
	if calls != 4 || len(rep.Probed) != 4 || len(rep.Entries) != 2 {
		t.Fatalf("calls %d: %+v", calls, rep)
	}
	old := entry(t, rep, "old:22")
	if old.Evidence != "probed" || old.Source != "probe" || !old.Blocking || len(old.Cannot) != 2 || !strings.Contains(old.Why, "SSH-2.0-OpenSSH_9.6p1") {
		t.Errorf("%+v", old)
	}
	if mid := entry(t, rep, "mid:22"); !mid.Blocking || strings.Join(mid.Cannot, ",") != sshcompat.HostKey {
		t.Errorf("%+v", mid)
	}
	if len(rep.Unknown) != 1 || !strings.Contains(rep.Unknown[0], "down:22: could not be probed: connection refused") {
		t.Errorf("unknown %v", rep.Unknown)
	}
	if md := rep.Markdown(); !strings.Contains(md, "and the hosts probed live (old:22, mid:22, new:22, down:22)") || !strings.Contains(md, "probe (probed) | yes |") {
		t.Errorf("markdown:\n%s", md)
	}
}

// The live probe against real servers: 9.6p1 lacks both, 10.2p1 lacks the
// host key type, 10.6p2 lacks nothing.
func TestProbeRealServers(t *testing.T) {
	old := sshtest.Start(t, images.OpenSSH96, "")
	mid := sshtest.Start(t, images.OpenSSH102, "")
	cur := sshtest.Start(t, images.OpenSSH106, "")
	rep := sshcompat.Build(sshcompat.Inventory{}, sshcompat.Options{Probe: []string{old.Addr, mid.Addr, cur.Addr}})
	if len(rep.Entries) != 2 || len(rep.Unknown) != 0 {
		t.Fatalf("%+v", rep)
	}
	if e := entry(t, rep, old.Addr); strings.Join(e.Cannot, ",") != sshcompat.HostKey+","+sshcompat.Kex || !strings.Contains(e.Why, "OpenSSH_9.6p1") {
		t.Errorf("%+v", e)
	}
	if e := entry(t, rep, mid.Addr); strings.Join(e.Cannot, ",") != sshcompat.HostKey || !strings.Contains(e.Why, "OpenSSH_10.2") || !e.Blocking {
		t.Errorf("%+v", e)
	}
}

func TestUserKeyRows(t *testing.T) {
	inv := sshcompat.Inventory{
		Servers: []sshcompat.Server{{File: "a/sshd_config", Line: 1, Version: "9.6p1"}, {File: "b/sshd_config", Line: 4, Version: "10.6p2", PubkeyAccepted: "ssh-ed25519"}, {File: "c/sshd_config", Line: 1}},
		Holders: []sshcompat.Holder{{File: "keys", Line: 1, Holder: "bob", Source: "authorized_keys", Classical: []string{"ssh-ed25519 k1"}, Hybrid: []string{"ssh-mldsa44-ed25519 k2"}},
			{File: "keys", Line: 3, Holder: "carol", Source: "authorized_keys", Classical: []string{"ssh-rsa k3"}},
			{File: "keys", Line: 4, Holder: "dave", Source: "authorized_keys", Hybrid: []string{"ssh-mldsa44-ed25519 k4"}}},
		KeygenSites: []sshcompat.KeygenSite{{File: "ci.yml", Line: 9, Tool: "ssh-keygen", KeyType: "ed25519", Version: "9.6p1", Where: "runner", Supported: "no"}},
		Clients:     []sshcompat.ClientConfig{{File: ".ssh/config", Line: 2, Pins: []string{"Host *: kexalgorithms curve25519-sha256"}}},
	}
	blocking, unknown := sshcompat.UserKeyBlockers(inv)
	if len(blocking) != 2 || !strings.Contains(blocking[0], "OpenSSH 9.6p1") || !strings.Contains(blocking[1], "pins PubkeyAcceptedAlgorithms ssh-ed25519") ||
		len(unknown) != 1 || unknown[0] != "c/sshd_config" {
		t.Fatalf("blocking %v unknown %v", blocking, unknown)
	}
	rep := sshcompat.Build(inv, sshcompat.Options{})
	phases := []string{}
	for _, h := range rep.Holders {
		phases = append(phases, h.Holder+"="+h.Phase+":"+strings.Join(h.BlockedBy, ";"))
	}
	if strings.Join(phases, " ") != "bob=2:"+strings.Join(blocking, ";")+" carol=1: dave=done:" {
		t.Errorf("phases %v", phases)
	}
	md := rep.Markdown()
	for _, s := range []string{"## User keys by holder", "| bob | ssh-ed25519 k1 | ssh-mldsa44-ed25519 k2 | 2 |", "## Key generation sites", "| ci.yml:9 | ssh-keygen | ed25519 | 9.6p1 (runner) | no |",
		"## Client configurations", "| .ssh/config:2 | unknown | Host *: kexalgorithms curve25519-sha256 | no |"} {
		if !strings.Contains(md, s) {
			t.Errorf("markdown lacks %q:\n%s", s, md)
		}
	}
}
