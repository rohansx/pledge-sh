package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

// Public keys for the seeded cases, generated once with OpenSSH 10.6p2 for
// this file (the private halves were discarded).
const (
	seedHybridDana    = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA0flDjnAS8FmjE1UIEYkvrc7zuGcxKe2+qy/tfgOh3/I8aa2uBg2f7ANVzZfxt2f+9MQ9O+6iCJ0Tfr9V9qPH4ZeNjVz9/6f69jtKr8QS4oj63hfiTlL6ce/gabQhBQPFG1cGDgKzyqaUJ84gDaQE1otJkKYTFy/raawRYONcV0Th/jU9Argcea7PYlKdEQ36AtHWUYTrFTGJ9uR/Bcg8sac+QoEH2JVjScwwWMCRkNpP7RxYbNsX/aDX9sZp6nJpfhGJmuGYXWMDLf/YjlCowEEsdr913J+zktL16BF6Wz0CvJLh5MHEt1E25ecaSRY+OUMDzqDq6nE4UXbZ+1rtniWbVTY3mV+LrDJ8aWEUorgH2AjjwevyB+JhjaNLi7qwLOKIWZ9LAR7sFwNLVfdVrHDh+UdPxqx9WIJV4HC/fDRz/+b9Q7WL3hKR8H4ixyhFFrzo6Tbe1veQNqu4cWytkKrRwVjjhcbo0IeeroDRan8QpKrljjgqyfB1GhDC4u3/9qc/qbCZn01DbdMd4PmmQ8KhpoJFdcLz9Vm/JPyS4/hDJOrkNYEyD285zsPWXcX27CO5Le6FYPnGsdWmN84PtFj4hYBeir++BxoDNCgecG/uy2EwJhUUJ73EG5YtLkGJwemJvAtJZAyUMHhLwAkQvA9zF9wR3jDCHf4Jq1veFnw5GQdIkb3TxleXw84/s2YQKT55FoZbZ31HWFUwc4jtXbf5e7Js8kaFEwfgaPSV4bJSNW/QjNFgnM4CasHrxo9jQllRr+25Ad3HkOXt42IqqpIPj6tw92v+n5pyaaPGSfvYt0DmMTzIx269UB+gNwTUOdDz/52COF6GPLYgKoD9mEnWUcScg9nR2q+UgP0wqrVMZuENo5pF19J7WZV41KBWb9WpItEMDO1JrwX0X/iu+Q65Tfsq1gSU0vJMr3UMmABKfYzY9uKJiAT+TXTmVhmjDcjhPH3WFgXtEt/uNIXCoOJSfLLE13+tD8+gKVqRGjV8KIsqOuhR7Tn/OI7p8NqtuLe5DrLxOiGSq6OIRiCMpHccgg2kbSNE72KomzKpEw2LolAjqky0mdFC74VXrg2V8Z3/EQ2a64gDQcWMQLOLkB3CQGhzIyEDASBKqRpIn9HSoydvvuOC8OEQTuByhqeKcWiyr/Njm2k0XG9mlUheuQiXa6zRheehIRMvV4cb5oscTX7SSBxaE0u5ksNURJ7BRizid2H8fwH2BJ6/vgg4LiQE2W04Ri7zNL4ugbyyjnHwPbmzBtHqcb/dEDQjTxYlx3391B6lTJr3d+COYR2f+Cn1ghHxXUmax5SURVaUd6K7hCG53q4NVR5pyY42IsNr4cpDi03/KIS77MVnnPv7zPm+nhnp6XQHblsyeB9Tlsz+iCIERmsDfxuOZ9/kQ3EuP24Tom5XJJc6MIcSD0lCLtzRMqQLcsC46d3nfNYedS82ceiBQFdLuerdg9yUJxg8vu/3wWjdbGuLonJZjAGxETNBpDabh3gY6qbr8eGgMXReKExQFS/oWZbKe+A0/qWecgfLOj6Xur/D4UdT4e4gUX7nVc0itHcN4tNm5Efu8v4oALYynBjgh/WBYdHIsrjF39t0hY5Srmx7vFvNLE+iwGkQ9izL3Kljr8c4TlQj2s2/+1QN5LrGWn3k1QNnqfF7LYzNtJBMqOxZkf0YqtzZ7LW4IMZ0WG4WHjTkWeb49zi5FZR/nH7Kl7Qhx8zH5zSqlB8drzEPzr1ZGgd/LHPUgG79CYzYl2Mq1fMF3fYT7p4YLcg2al3qkIzE9dyCVzjp"
	seedEd25519Dana   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBuYi+eyBzkxEYBVwxYcWt4IquIN4o+cYzzN2e080RfX"
	seedHybridDeploy  = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAycEK4GH8Kr4amkM/dIFXRAOsyaL3zHhBJPOd7qviTJjyt0K6Juh1Zt4OiczMLX/eZ9YoCtwvOuVTm13lUjGbBuHDDJ775f9XQ/AvdGO8Qkf16eixkh95CCvKhoPgwr6prS32mYy6wATr0nn0BNUaghSuX3B0ddUv/PppYonM5XsXA2C61TqtISump5BcRC+ZfP62WK3b4aM+AdBg+K9iwXqRq5/05BsjRXEf3CODPHxFDlibHtcmea8u5rKBSvZBB2G4eODvnaZ9jbi6OLvJE6GG2sWP6s3oLWrJP7Qx66DB77liRK5iJ9Gd0bs+qrCy/PFjZdYV+BtqxKFVkBkYgCDeGlTC50PLjrbKy0dNB0K0lj5WnjuBZT14JhKqtpTyo+j6t7Z4CzPfP7FsupCGtOGFASYJM/Qiz3NAFA49wVMiiR+FZqJ4fg8e0u66U0E8DCMdOkbmQF2DslD3tadL7ce9I2ppn9Q/11JMYLEEygdAJvFjjhJDmV4BfBxpQtUw0Fu54CGmMqSjtjTcn2jlJQFMUZBdJ54HMTAB4E7fjNK5XZSGhmYvb8Z3UIWcERyE7UU/AmACVSBvORwV+2omibFHsGlqfCvveonMdTeCPUbn7970jhyvSP4WNcsN8Ft7ureYFTLVLMAVjbyH8PVnwtBR6eNKMII0x7NIgDO2cUkU3i/YwlkRyCGa01s1PcRZgP89UdEn/sEalWi1W8jHEWq/+jLpZZG+phRL+8yvNb7k4RA+LHMWoGBx0WcDY5Nc2UmUXeHtiLlaJOasAcSIUlNqNi+6FkC+fr+fYpv/16+F7+BLpKp7L/41AHFvu1a3lkffrlOkCp/SL6QVAIcCE4VNsERwTupmAJmmbBTQixP8DYDTHocKgc04C/V+ThUdUjFZz4EBoqGGmZwDtsBIqVn2xHCEmqe4DSQReMBjGwg5Y69BkccguYFEE4gvtDrRoUxF1U8aKVQLK4M45eo8qCAa/z+HGv8ftD1O/LkvDfBFxaGEQpeagDXBhzpBA1L//we15sA5gqZSltcsjd7e9M2jI99gSnLb5tn8Zzm39DdPzqsnCc5FTTuoZk6LZupYwu9DwgB0c7/c6betgma+67SJ8SjVGIXKNKwGrCEb13IeqrOwYu48zlI5Kc2eGlBg1CCFDjeFQKx7eLbaJXMiDu7PVaf0GBBXrkspKajlOFKw3p7AHAxdi020o6FsfD+iuPjwTJKMC0x30mboiWqWB9kFxqNxULjG1PFzgeBdq45UWtlGImprHjTFGDHbK0fjE4PzrFel8G0/dzLBCqSWs3zTq/cwKs3LDDZLY5pfrwSXjPOWGjRYmDm8H4g/Xt2+zr6pzoUjg4lLWqCnR4xGX5+mnFabAfZAu3WpAavnNAJZh69e0qVslpmtA+Qbxq7HN7UWuoWn5fYTvg8zxCrTWcliMCexCCLfsI1i56pjtNQ6O5bI91g2DyqUiQjbOdNUeDHmqNmI2hwC2EcRjFmIlKy9Un0p+qq9Lwu/IJOLsXybZn0MNNtKsxXAlVtdvqEs4jOBq8N3t4QP2jz8XW5TG0GGa5YkzOrRaOUwL/4p/pnd3a91P6dbh4e5LgId/zwFmwidDSN5QwvqNScN/9I/6++4o/l+6Di5j5D9JjPnC30i9XTwcLC54e8admhmGVgM+ZM+0mEhhxfgrEwMwnhafFmJp/GpX06cyzMJpLA6m14swWgwRRUOyR89Pw/I/KksIigWiMJV/zJirg8a2mAaAnWar+OhzHr3CaMAiUKFecz+6dWPMB6oNeTrNRqlgr2j"
	seedEd25519Deploy = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKu6PbX40eFMmIw9JxUjdUyWhpk6TOsoW7hewIn2mVLx"
)

// SSH client configurations and user keys. Every expectation was written
// before the engine ran on the case.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	Register(
		// Client configurations on real repositories.
		Case{ID: "ssh-client-cyphar-dotfiles", Stack: "openssh", Pin: pin(realrepo.CypharDotfiles), File: ".ssh/config", Line: 29,
			Want: fix.Fixed, WantDiff: []string{"ssh-mldsa44-ed25519", "+KexAlgorithms mlkem768x25519-sha256,"},
			Why: "HostKeyAlgorithms is pinned with certificates and no hybrid, and mlkem768x25519-sha256 sits behind sntrup761: the hybrid key types are appended (certificate variant too) and mlkem moves first; every classical name stays."},
		Case{ID: "ssh-client-earnestly-home-kex", Stack: "openssh", Pin: pin(realrepo.EarnestlyHome), File: ".ssh/config", Line: 44,
			Want: fix.Fixed, WantCode: finding.SSHKexClassical, WantDiff: []string{"+    KexAlgorithms mlkem768x25519-sha256,curve25519-sha256@libssh.org"},
			Why: "Host * pins classical key exchange only; the hybrid goes first and the classical methods stay for servers that have not moved."},
		Case{ID: "ssh-client-hardening-role-shared-list", Stack: "openssh", Pin: pin(realrepo.AnsibleRoleHardening), File: "templates/etc/ssh/ssh_config.j2", Line: 18,
			Want: fix.Blocked,
			Why:  "The client template renders the same list as sshd_config.j2, and the role declares platforms whose OpenSSH (Debian trixie 10.0p1) refuses ssh-mldsa44-ed25519 in HostKeyAlgorithms."},

		// Authorized keys on real repositories: phase one, per holder.
		Case{ID: "ssh-authkeys-zeus-sk-holder", Stack: "openssh", Pin: pin(realrepo.ZeusAnsibleConfig), File: "vars/authorized_keys.yml", Line: 4,
			Want: fix.Blocked,
			Why:  "Two hardware security keys for one person and no hybrid key: only the holder can make the new key, and OpenSSH has no security-key variant of the hybrid."},
		Case{ID: "ssh-authkeys-zeus-ed25519-holder", Stack: "openssh", Pin: pin(realrepo.ZeusAnsibleConfig), File: "vars/authorized_keys.yml", Line: 7,
			Want: fix.Blocked,
			Why:  "Two Ed25519 keys for one person (desktop and laptop): phase one is a blocker with the steps for the holder."},
		Case{ID: "ssh-authkeys-rwrs-account", Stack: "openssh", Pin: pin(realrepo.AdsrRwRs), File: "users/k/authorized_keys", Line: 1,
			Want: fix.Blocked,
			Why:  "One account's authorized_keys file with a classical key only."},

		// Key generation sites on real repositories.
		Case{ID: "ssh-keygen-hashicat-terraform", Stack: "openssh", Pin: pin(realrepo.HashicatAWS), File: "main.tf", Line: 188,
			Want: fix.Blocked,
			Why:  "Terraform's tls provider generates RSA, ECDSA and Ed25519 only."},
		Case{ID: "ssh-keygen-proxmox-user-module", Stack: "openssh", Pin: pin(realrepo.LaeProxmox), File: "tasks/ssh_cluster_config.yml", Line: 9,
			Want: fix.Blocked,
			Why:  "The role runs on Debian buster to trixie; none of their ssh-keygen versions can make the hybrid key."},
		Case{ID: "ssh-keygen-openwisp-user-module", Stack: "openssh", Pin: pin(realrepo.OpenWISP2), File: "tasks/ssh.yml", Line: 16,
			Want: fix.Blocked,
			Why:  "The role declares Ubuntu jammy and noble and Debian bookworm, whose ssh-keygen predates 10.6."},
		Case{ID: "ssh-keygen-workbench-openssh-keypair", Stack: "openssh", Pin: pin(realrepo.StrboulWorkbench), File: "system/arch/main/playbooks/ssh/keypairs_ed25519.yml", Line: 13,
			Want: fix.Fixed, WantDiff: []string{"type: mldsa44-ed25519", "regenerate: never"},
			Why: "community.crypto.openssh_keypair supports the type with its ssh-keygen backend; existing keys must not be regenerated by the type change."},
		Case{ID: "ssh-keygen-sshchat-untagged-alpine", Stack: "openssh", Pin: pin(realrepo.ShazowSSHChat), File: "Dockerfile", Line: 13,
			Want: fix.Blocked,
			Why:  "The image builds FROM an untagged alpine; which ssh-keygen runs is not known, and an old one fails the build."},
		Case{ID: "ssh-keygen-sshfs-ubuntu-2404-runner", Stack: "openssh", Pin: pin(realrepo.LibfuseSSHFS), File: ".github/workflows/build-ubuntu.yml", Line: 61,
			Want: fix.Blocked, WantCode: finding.SSHTooOld,
			Why: "The job runs on ubuntu-24.04, whose ssh-keygen (OpenSSH 9.6p1) has no mldsa44-ed25519."},

		// Seeded: no pinned real repository shows these cases.
		Case{ID: "ssh-authkeys-phase2-seeded", Stack: "openssh", File: "deploy/authorized_keys", Line: 1,
			Files: map[string]string{"deploy/authorized_keys": seedEd25519Dana + " dana@laptop\n" + seedHybridDana + " dana@laptop\n"},
			Want:  fix.Fixed, WantDiff: []string{"-ssh-ed25519 "},
			Why: "The holder committed an ssh-mldsa44-ed25519 key beside the classical one and no server here is too old: phase two removes the classical key."},
		Case{ID: "ssh-authkeys-phase2-blocked-by-96-sshd", Stack: "openssh", File: "deploy/authorized_keys", Line: 1,
			Files: map[string]string{
				"deploy/authorized_keys": seedEd25519Dana + " dana@laptop\n" + seedHybridDana + " dana@laptop\n",
				"Dockerfile":             "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y openssh-server\nCOPY sshd_config /etc/ssh/sshd_config\n",
				"sshd_config":            "Port 22\nPasswordAuthentication no\n",
			},
			Want: fix.Blocked,
			Why:  "The repository's sshd runs on Ubuntu 24.04 (OpenSSH 9.6p1), which refuses ssh-mldsa44-ed25519 user keys: removing the classical key would lock the holder out."},
		Case{ID: "ssh-authkeys-ansible-task-phase2-seeded", Stack: "openssh", File: "tasks/main.yml", Line: 4,
			Files: map[string]string{"tasks/main.yml": "- name: Old deploy key\n  ansible.posix.authorized_key:\n    user: deploy\n    key: \"" + seedEd25519Deploy + " deploy\"\n" +
				"- name: New deploy key\n  ansible.posix.authorized_key:\n    user: deploy\n    key: \"" + seedHybridDeploy + " deploy\"\n"},
			Want: fix.Fixed, WantDiff: []string{"+    state: absent"},
			Why: "Ansible authorized_key tasks: removing the old line from the repository would leave the key on the hosts, so the task gets state: absent."},
		Case{ID: "ssh-keygen-shell-script-seeded", Stack: "openssh", File: "scripts/make-deploy-key.sh", Line: 3,
			Files: map[string]string{"scripts/make-deploy-key.sh": "#!/bin/sh\nset -e\nssh-keygen -t ed25519 -N \"\" -C deploy -f deploy_key\n"},
			Want:  fix.Fixed, WantDiff: []string{"-t mldsa44-ed25519"},
			Why: "A plain script with no pinned OpenSSH: the type changes, and the key it now makes logs in to an OpenSSH 10.6 sshd."},
		Case{ID: "ssh-client-config-in-ubuntu-2404-image", Stack: "openssh", File: "ssh_config", Line: 2,
			Files: map[string]string{
				"ssh_config": "Host *\n    KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n",
				"Dockerfile": "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y openssh-client\nCOPY ssh_config /etc/ssh/ssh_config\n",
			},
			Want: fix.Blocked, WantCode: finding.SSHTooOld,
			Why: "The client is OpenSSH 9.6p1, which stops on an unknown KexAlgorithms name."},
		Case{ID: "ssh-client-plus-modifier-ready", Stack: "openssh", File: "ssh_config", Line: 2,
			Files: map[string]string{"ssh_config": "Host legacy-*\n    KexAlgorithms +diffie-hellman-group14-sha256\n    HostKeyAlgorithms +ssh-rsa\n"},
			Want:  fix.Ready, WantCode: finding.SSHReady,
			Why: "\"+\" keeps the defaults, which already put mlkem768x25519-sha256 first and include ssh-mldsa44-ed25519."},
		Case{ID: "ssh-server-pubkey-accepted-seeded", Stack: "openssh", File: "sshd_config", Line: 2,
			Files: map[string]string{"sshd_config": "Port 22\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\nPubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512\nPasswordAuthentication no\n"},
			Want:  fix.Fixed, WantCode: finding.SSHUserKeyClassical, WantDiff: []string{"+PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512"},
			Why: "The hybrid host key is there, but users still cannot log in with hybrid keys: the pinned list gains the type and keeps its entries."},
	)
}
