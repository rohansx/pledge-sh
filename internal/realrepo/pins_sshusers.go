package realrepo

// Pinned repositories for SSH client configurations and user keys.
var (
	// Client configurations.

	// Dotfiles whose ~/.ssh/config pins HostKeyAlgorithms (with
	// certificates) without the hybrid, and KexAlgorithms with
	// mlkem768x25519-sha256 behind sntrup761.
	CypharDotfiles = Pin{"cyphar/dotfiles", "5ba815d398344b37754e6c5305fa9ebfa4fd88a4"}
	// Dotfiles whose ~/.ssh/config pins classical KexAlgorithms for Host *.
	EarnestlyHome = Pin{"Earnestly/home", "91b7ac21b6001ec32a7c108937636519f2d5bded"}
	// (konstruktoid/ansible-role-hardening, pinned in pins_more.go, renders
	// its ssh_config.j2 from the same lists as its sshd_config.j2.)

	// Authorized keys.

	// An Ansible variable holding a team's authorized_keys block: hardware
	// security keys and Ed25519 keys, one or two per person.
	ZeusAnsibleConfig = Pin{"ZeusWPI/ansible-config", "3c22cfd5ac260de44964ff7044397ec4c41bb331"}
	// A shared shell host with one authorized_keys file per account
	// (users/<name>/authorized_keys).
	AdsrRwRs = Pin{"adsr/rw.rs", "c7e8ef6a0b2b81f81b2039795450896fbc0190ae"}

	// Key generation sites.

	// Terraform tls_private_key (ED25519) handed to aws_key_pair.
	HashicatAWS = Pin{"hashicorp/hashicat-aws", "1799f9123b2bab08cb0cb1ca00e797c30cc11dfc"}
	// Ansible user module generating an ed25519 key for root on Proxmox
	// cluster nodes; the role declares Debian buster to trixie.
	LaeProxmox = Pin{"lae/ansible-role-proxmox", "bf0f207e579269b06231b4f90c8d35cc7592a160"}
	// Ansible user module generating an ed25519 key; the role declares
	// Debian and Ubuntu releases from jammy to resolute.
	OpenWISP2 = Pin{"openwisp/ansible-openwisp2", "665ec0ceb09222a44241e5c57807dad0fced0a62"}
	// community.crypto.openssh_keypair generating an ed25519 key on Arch.
	StrboulWorkbench = Pin{"strboul/workbench", "8522855496b8d629a05cf4cd44dd7638e570ff90"}
	// A Dockerfile FROM an untagged alpine running ssh-keygen -t rsa.
	ShazowSSHChat = Pin{"shazow/ssh-chat", "cb2849f9e52e83ef32acae9eb650890e62e2b770"}
	// A GitHub workflow on ubuntu-24.04 (OpenSSH 9.6p1) running
	// ssh-keygen -t ed25519.
	LibfuseSSHFS = Pin{"libfuse/sshfs", "ba33bab77006cfb81cbd6ecc44a8fc2728d24793"}
)
