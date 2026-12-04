# Pledge

Pledge finds TLS, SSH and signing configuration that still relies on classical cryptography, changes it to post-quantum algorithms, and proves each change with real handshakes before it opens a pull request.

It does three things that a scanner does not:

1. **It fixes.** A recipe edits the exact setting, in the file that controls it (a Helm value, a Terraform variable, a base image tag), not only where it is used.
2. **It proves.** The service is built in an isolated container and probed before and after the change by a wire-level client, Go's `crypto/tls`, and two pinned OpenSSL builds. A fix that does not pass is never proposed.
3. **It signs.** Each result becomes a pledge record: what was tested, on which image, with which outcome, signed with ML-DSA-65.

## What it covers

| Layer | Stacks | What happens |
|---|---|---|
| TLS key exchange | nginx, HAProxy, Apache httpd, Envoy, ingress-nginx and Envoy Gateway on Kubernetes | Fixed and proved in a container |
| TLS key exchange | Go, Node.js, Python and Java services, Caddy, Traefik | Fixed and proved in a container (Java only under the `strict` profile) |
| TLS key exchange | Rust services on rustls | Fixed and proved on a generated server with the same rustls version and provider; the project's own binary is not built |
| TLS key exchange | AWS load balancer policies (Terraform, CloudFormation) | Change proposed; proved only against a staging endpoint you nominate |
| TLS key exchange | Google Cloud SSL policies (Terraform, gcloud scripts, Config Connector) | Found and explained from Google's documentation; the one documented setting (`post_quantum_key_exchange`) is changed only as a proposal, against a staging endpoint you nominate. Nothing is proved against Google Cloud |
| TLS key exchange | Azure Application Gateway TLS policies (Terraform, ARM JSON), Front Door custom domains (Terraform) | Found and explained; never changed. Microsoft documents no post-quantum policy for Application Gateway, so none is proposed. Nothing is proved against Azure |
| SSH | OpenSSH server and client configuration | See [docs/STATUS.md](docs/STATUS.md) |
| Authentication | Certificate and CA keys (cert-manager, cfssl, step-ca, Vault, Terraform, OpenSSL), token signing | Stopgap key sizes fixed where a tool can be exercised; token signing is reported, never changed |

[docs/STATUS.md](docs/STATUS.md) says exactly what is verified, on which real repositories, and what is not.

## Try it

```bash
make build clients
```

Prove what any TLS server negotiates (no repository needed):

```bash
bin/kxproof -profile aligned example.com:443
```

Scan a repository:

```bash
bin/pledge scan path/to/repo
```

Fix what can be fixed, with proof. Patches, pull request text and signed records go to `.pledge/out`; add `-apply` to change the working tree:

```bash
bin/pledge fix path/to/repo
```

Check a record:

```bash
bin/pledge record verify -pub ~/.pledge/signing.key.pub path/to/repo/.pledge/out/<id>.record.json
```

`pledge fix` needs Docker. `pledge scan`, `export`, `import` and `kxproof` do not.

## The tests behind a fix

| Test | Client | Passes when |
|---|---|---|
| T1 | Sends a hybrid key share | The hybrid is negotiated |
| T2 | Supports the hybrid but sends only a classical share | The server asks it to retry with the hybrid (no silent fallback) |
| T3–T5 | Offers only P-384, only X25519, only P-256 | Each is accepted or refused as the profile says |
| T6 | TLS 1.2 | Unchanged, or refused where the profile says so |
| T7 | – | The server's own config test passes and it answers a request |
| T8 | – | The certificate chain is unchanged |
| T9 | – | The repository's own test command passes, if one is set |
| X1, X2 | OpenSSL 3.5 and 3.0 `s_client` | A second implementation agrees |
| S1 | – | The server's own log names the same group the client saw |

T2 exists because of a trap measured on real servers: `X25519MLKEM768:secp384r1` on OpenSSL 3.5 lists the hybrid and still hands a classical key exchange to a client that sent a P-384 share. `X25519MLKEM768/secp384r1` does not.

## Policy

A repository may carry `.pledge/policy.yaml`. Without one, the default applies.

```yaml
version: 1
baseline: nsa-2026-12
key_exchange:
  profile: aligned        # aligned | compatible | strict | cnsa2
  tls12: keep             # keep | disable
overrides:
  - path: legacy/**
    profile: compatible
    reason: partner devices that only speak X25519
    expires: 2027-06-30
staging:
  - path: infra/alb.tf
    endpoint: staging.example.com:443
```

| Profile | Group list (OpenSSL syntax) |
|---|---|
| aligned | `X25519MLKEM768/secp384r1` |
| compatible | `X25519MLKEM768/X25519:secp384r1` |
| strict | `X25519MLKEM768` |
| cnsa2 | `SecP384r1MLKEM1024/X25519MLKEM768/secp384r1` |

Overrides need a reason and an expiry date. An expired override becomes a finding.

## The GitHub App

`pledge serve` runs the app and its web interface: it scans on install and on push, opens pull requests on `pledge/` branches, opens an issue when a fix is blocked, and posts a check on every pull request that fails when the change adds a finding. See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Safety properties

- The model, when one is configured, only proposes. Its answers are validated by deterministic code, the diff is checked against the files tied to the finding, and the proof runs outside it. It cannot mark its own work as passing.
- Test files, CI files, keys and files that look like secrets are never edited. Files that look like secrets are never read.
- Test containers have no network. Certificates and host keys used in tests are generated for the test and thrown away.
- Pledge pushes only to branches that start with `pledge/`.

## Development

```bash
make test        # everything; needs Docker and network access to GitHub for the pinned repositories
make test-short  # no Docker
make eval        # the evaluation set
```

Tests run against real open-source repositories pinned by commit (`internal/realrepo`). To add a stack, read [docs/ADDING_A_STACK.md](docs/ADDING_A_STACK.md).
