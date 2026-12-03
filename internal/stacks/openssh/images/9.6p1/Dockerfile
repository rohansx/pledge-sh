# Stock OpenSSH 9.6p1 (Ubuntu 24.04): no mlkem768x25519-sha256, no ssh-mldsa44-ed25519.
# Host keys are removed; the rig generates throwaway keys when the container starts.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_*_key* && mkdir -p /run/sshd
