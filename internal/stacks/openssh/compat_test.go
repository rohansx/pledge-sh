package openssh_test

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshcompat"
	"github.com/pledge-dev/pledge/internal/stacks/openssh"
)

func find(rep *sshcompat.Report, name string) (sshcompat.Entry, bool) {
	for _, e := range rep.Entries {
		if e.Name == name {
			return e, true
		}
	}
	return sshcompat.Entry{}, false
}

// drduh/config ships an ssh_config that pins HostKeyAlgorithms: that client
// would refuse a host left with only the hybrid key.
func TestCompatDrduh(t *testing.T) {
	rep := openssh.CompatReport(repo.Open(realrepo.Checkout(t, realrepo.DrduhConfig)), nil)
	e, ok := find(rep, "Host *")
	if !ok || len(rep.Entries) != 1 || e.Source != "ssh_config:41" || !e.Blocking || e.Kind != "client" ||
		!strings.Contains(e.Why, "HostKeyAlgorithms is pinned to rsa-sha2-512,rsa-sha2-256,ssh-ed25519") {
		t.Fatalf("%+v", rep.Entries)
	}
	if rep.Clean() || len(rep.Probed) != 0 {
		t.Error("the pin blocks phase 2; nothing is probed without addresses")
	}
	if u := strings.Join(rep.Unknown, "\n"); !strings.Contains(u, "sshd_config:1: nothing in the repository says which OpenSSH version") {
		t.Errorf("unknown: %s", u)
	}
}

// roots/trellis keeps known_hosts entries in group_vars, all classical, and
// client lists that come from template expressions.
func TestCompatTrellis(t *testing.T) {
	rep := openssh.CompatReport(repo.Open(realrepo.Checkout(t, realrepo.RootsTrellis)), nil)
	if len(rep.Entries) != 3 || len(rep.Blockers()) != 3 {
		t.Fatalf("%+v", rep.Entries)
	}
	for name, src := range map[string]string{"github.com": "group_vars/all/known_hosts.yml:8", "bitbucket.org": "group_vars/all/known_hosts.yml:12", "gitlab.com": "group_vars/all/known_hosts.yml:16"} {
		if e, ok := find(rep, name); !ok || e.Source != src || e.Kind != "host" || e.Cannot[0] != sshcompat.HostKey {
			t.Errorf("%s: %+v", name, e)
		}
	}
	u := strings.Join(rep.Unknown, "\n")
	if !strings.Contains(u, "roles/sshd/templates/ssh_config.j2:13: hostkeyalgorithms for Host * comes from a template") || !strings.Contains(u, "roles/sshd/templates/ssh_config.j2:17: kexalgorithms") {
		t.Errorf("unknown: %s", u)
	}
}

// splunk/eventgen: nothing in the repository blocks, and the report says
// what it could not determine instead of calling the image fine.
func TestCompatEventgenAndBastion(t *testing.T) {
	rep := openssh.CompatReport(repo.Open(realrepo.Checkout(t, realrepo.SplunkEventgen)), nil)
	if !rep.Clean() || len(rep.Entries) != 0 || !strings.Contains(strings.Join(rep.Unknown, "\n"), "the OpenSSH version of image redis:5.0.5-alpine is not known") {
		t.Fatalf("%+v", rep)
	}
	rep = openssh.CompatReport(repo.Open(realrepo.Checkout(t, realrepo.OVHBastion)), nil)
	e, ok := find(rep, "debian:trixie")
	if !ok || e.Source != "docker/Dockerfile.tester:1" || strings.Join(e.Cannot, ",") != sshcompat.HostKey || !strings.Contains(e.Why, "OpenSSH 10.0p1 (from Pledge's image table, not read from a running binary)") {
		t.Fatalf("%+v", rep.Entries)
	}
}
