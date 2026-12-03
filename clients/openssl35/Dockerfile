# Scripted handshakes with a library that implements X25519MLKEM768.
FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN openssl list -kem-algorithms | grep -qi mlkem768
ENTRYPOINT ["openssl"]
