# Stock OpenSSH 10.2p1 (Ubuntu 26.04): mlkem768x25519-sha256 yes, ssh-mldsa44-ed25519 no.
# Host keys are removed; the rig generates throwaway keys when the container starts.
FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_*_key* && mkdir -p /run/sshd
