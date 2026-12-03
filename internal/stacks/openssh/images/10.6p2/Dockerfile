# OpenSSH 10.6p2 built from source: the first release line with the final
# ssh-mldsa44-ed25519 key type. The build context must hold the
# openssh-portable source tree (tag V_10_6_P2) in src/; there is no network
# access to GitHub during the build, only to the Ubuntu package mirrors.
FROM ubuntu:26.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential autoconf automake libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
COPY src /src
WORKDIR /src
RUN autoreconf && ./configure --prefix=/usr --sysconfdir=/etc/ssh --with-privsep-path=/run/sshd --without-pam \
 && make -j8 && make install-nokeys DESTDIR=/out
FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 zlib1g && rm -rf /var/lib/apt/lists/* \
 && (id sshd >/dev/null 2>&1 || useradd -r -d /run/sshd -s /usr/sbin/nologin sshd) && mkdir -p /run/sshd
COPY --from=build /out/ /
