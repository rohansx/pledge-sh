package realrepo

// Pinned repositories for the SSH layer (version 2).
var (
	// A Docker image that ships its own sshd_config with pinned classical
	// key exchange and an RSA host key (dockerfiles/sshd_config).
	SplunkEventgen = Pin{"splunk/eventgen", "52542a6565ab75d7f1ad7debbdf75cfa9b79d226"}
	// Dotfiles with a hardened sshd_config and ssh_config: the hybrid is
	// already first, but classical methods and classical host keys are pinned.
	DrduhConfig = Pin{"drduh/config", "6ec266268d883d06ffb884af3a253894afb85326"}
	// An Ansible role whose sshd_config.j2 takes its lists from role defaults.
	RootsTrellis = Pin{"roots/trellis", "14c56de884077992272ef66e3791854ecb319b4a"}
	// An Ansible role whose templates are named ssh_sshd_config.j2, one per
	// Ubuntu release (roles/system/ssh/templates/16.04/).
	MgcreaPlaybooks = Pin{"mgcrea/ansible-web-playbooks", "4365076c2698d4b61b8f772b3557430e098ef8fd"}
	// A Perl-templated sshd_config whose algorithm lists are computed by code.
	OVHBastion = Pin{"ovh/the-bastion", "96ec5f6808636926060c20cba3e06cebd988fc14"}
	// OpenSSH itself at V_10_6_P2, the first release line with the final
	// ssh-mldsa44-ed25519 key type. Tests build it to get a real sshd 10.6.
	OpenSSHPortable = Pin{"openssh/openssh-portable", "d449e662b6b8b8cb20e852d8084c269af1c5e8f1"}
)
