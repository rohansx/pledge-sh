# syntax=docker/dockerfile:1
# The Pledge service: web front end and job workers in one binary.
# Behind a TLS-inspecting proxy, pass its CA bundle as a build secret:
#   docker build --secret id=extra_ca,src=/path/to/ca-bundle.crt .
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pledge ./cmd/pledge \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/kxproof ./cmd/kxproof

# Workers shell out to git and to the docker client; the daemon is a sidecar.
FROM ubuntu:26.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git docker.io \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --uid 10001 pledge \
 && mkdir -p /var/lib/pledge && chown pledge /var/lib/pledge
COPY --from=build /out/pledge /out/kxproof /usr/local/bin/
COPY clients /usr/share/pledge/clients
USER pledge
ENV PLEDGE_LISTEN=:8080 PLEDGE_SIGNING_KEY=/var/lib/pledge/signing.key
EXPOSE 8080
ENTRYPOINT ["pledge"]
CMD ["serve"]
