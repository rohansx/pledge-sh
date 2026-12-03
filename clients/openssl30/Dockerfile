# A real TLS library with no ML-KEM, standing in for older servers and tools.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN openssl version | grep -q "OpenSSL 3.0"
ENTRYPOINT ["openssl"]
