# What works, what was verified, and what was not

Written 3 December 2026. "Verified" below means a test in this repository ran it and passed; it names the real repository where one was used.

## Evaluation set

`pledge eval` runs 42 cases: 35 on 28 real repositories pinned by commit, and 7 on seeded trees. Each case states the outcome a careful engineer would expect (fixed, ready, blocked or unverified) and is scored by the harness, never by a model's claim.

Last full run, all 42 in one go: **42 of 42 correct, 0 unsafe**, with no model configured (recipes and deterministic tracing only). The first run of the nginx cases scored 7 of 10 and found two real bugs, both fixed: the server-log cross-check compared the wrong group under the `cnsa2` profile, and the `strict` profile failed its own proof because TLS 1.2 clients can no longer connect once no classical group is kept.

The specification asked for 60 to 100 cases. There are 42. Each expected outcome was written after watching the stack behave, so the set guards against regressions more than it measures accuracy on unseen repositories.

## Version 1: TLS key exchange

| Stack | Verified on real repositories | Proof |
|---|---|---|
| nginx | h5bp/server-configs-nginx | Whole config or fragment on nginx 1.29 / OpenSSL 3.5; base image upgrade from Ubuntu 24.04 and nginx:1.27; Helm value traced to `values.yaml` |
| HAProxy | NetworkCats/rustyip, mnahkies/shoe-string-server | The repository's own config on haproxy:3.2; Jinja template by extraction |
| Apache httpd | ployt0/wp_app_api, JBlond/debian_build_apache24, h5bp/server-configs-apache | Snippet in a minimal httpd 2.4 |
| Envoy | madhon/KongGatewayDemo, EternisAI/enchanted-proxy | The repository's bootstrap on Envoy 1.37 |
| Kubernetes ingress | NickKeller/NginxIngressController, sergelogvinov/gitops-examples | The directives on stock nginx. **No ingress controller image was run.** |
| Go services | orkunkaraduman/go-httpproxy, go-fed/testsuite | The repository's own program compiled and started, or a generated server with the same settings |
| Node.js | 0xdbe-example/nodejs-https-server, millix/millix-node | The `ecdhCurve` option extracted into a small server on node:24 (OpenSSL 3.5); a Dockerfile on Node.js 20 is moved to a newer base image |
| Python | mammon-ircd/mammon, ecog-io/iso15118, hivesolutions/netius | `set_ecdh_curve` rewritten to `set_groups` and run on python:3.15; a context shared by a server and a client is blocked |
| Java (JSSE) | langsot/app-dating, cloudfoundry/credhub | `jdk.tls.namedGroups` on Temurin 25 and 27. Fixed only under the `strict` profile; see below |
| Rust (rustls) | svenstaro/miniserve, static-web-server/static-web-server | Detection only on real repositories. **No Rust fix was proved**: a build needs crates.io, which the test container cannot reach |
| Caddy | x86pup/infrastructure | The curves and protocol settings on caddy:2 |
| Traefik | Holi0317/homeserver-compose, vahempio/PKI-Traefik-mTLS | The TLS option on traefik:v3 |
| AWS load balancers | hashicorp/terraform-aws-terraform-enterprise-hvd, cloudposse/terraform-aws-alb, widdix/aws-cf-templates, Intai/xianbridal-co-nz | Detection and exact edits. **Never proved against AWS**: without a staging endpoint the outcome is "unverified". |

Measured facts worth knowing:

- On OpenSSL 3.5 (nginx, HAProxy, Apache), `X25519MLKEM768:secp384r1` is a silent fallback trap; `X25519MLKEM768/secp384r1` is not.
- Envoy 1.37 treats `ecdh_curves` order as strict preference and refuses to start with `SecP384r1MLKEM1024`, so the `cnsa2` profile is blocked there.
- Caddy 2.11 and Traefik 3.8 defaults negotiate the hybrid but accept classical-only clients the `aligned` profile refuses.
- JSSE has no preference tiers and never asks a client to retry with the hybrid, so the `aligned` profile cannot be met on Java: the outcome is a blocker. A hybrid-only list (`strict`, TLS 1.2 disabled) passes.
- rustls built on the ring provider has no ML-KEM whatever its version.
- On Go 1.24 an explicit curve list does not override `GODEBUG=tlsmlkem=0`; on Go 1.27 it does.

Not done or not verified in version 1:

- **Outbound (client) TLS** is detected and can be edited, but never proved: the harness tests servers only. These end as "unverified".
- The AWS post-quantum policy names could not be checked against AWS documentation from this environment.
- Google Cloud and Azure load balancers, GitLab and Bitbucket: not built.
- An endpoint with no group list and an unknown TLS library is reported as "unverified", not "ready", until a fix job tests it.

## Version 2: SSH

Verified on splunk/eventgen, drduh/config, roots/trellis and ovh/the-bastion, against OpenSSH 9.6p1, 10.2p1 and 10.6p2 (the last built from the openssh-portable source tag, because no distribution package had it).

- Key exchange: `KexAlgorithms` moved to `mlkem768x25519-sha256`, proved by a wire-level SSH probe and the real `ssh` client.
- Host keys, phase one: the `ssh-mldsa44-ed25519` key is added beside the existing keys. Phase two (removing the classical keys) is blocked while any committed `known_hosts` entry is classical.
- `pledge report ssh` lists what a rotation would lock out.

Not done: client `ssh_config` files are reported, never rewritten. User keys are inventory only. Ansible tasks and manual steps the recipe emits are not executed in the test. OpenSSH 10.4 and 10.5 were never run.

## Version 3: authentication

Verified on minio/operator, cert-manager/istio-csr, hashicorp/terraform-aws-vault, hashicorp-education/learn-vault-pki-engine, coreos/etcd-operator, smallstep/certificates, ananay/apple-auth, sideshow/apns2, bradleyfalzon/ghinstallation and apple/app-store-server-library-python.

- Certificate and CA keys: classical keys below the stopgap move to P-384 or RSA-3072 and above. The proof generates a throwaway CA and leaf with the configured parameters in OpenSSL 3.5 and checks the chain and a handshake. **cert-manager, cfssl, step-ca, Vault, Terraform and ACM PCA themselves were never run.**
- ML-DSA certificates are produced only for plain OpenSSL commands, and only when the policy asks for the target. Every other tool gets a blocker that names the missing support.
- Token signing is never changed. `pledge report auth` lists each signing site, what the library supports, and measured token sizes (an ML-DSA-65 token is 5,100 bytes and does not fit a 4,096-byte cookie).

Known misses: files whose names look like secrets (`credentials.py`, `*-tls-secret.yaml`) are never read, so signing code or certificates inside them are not found. Algorithms passed through variables across files are not traced.

## The service

| Part | State |
|---|---|
| Orchestrator: install, scan, fix, pull request, pull request check, merge, rescan | Verified end to end on h5bp/server-configs-nginx against an in-process stand-in for GitHub that checks App signatures and serves real git repositories |
| Store | Memory and PostgreSQL 16 pass the same contract test, including concurrent job claims |
| Web interface | Sign-in, CSRF, policy editor, records, evidence export tested; rendered and inspected at desktop and phone width |
| Records | ML-DSA-65 signing and verification tested, including tampering |
| Plans and usage statement | Tested. **No payment processor is connected**: Pledge meters, it does not charge. |
| **github.com** | **Never contacted.** No GitHub App was registered, so nothing has run against the real API. |
| **Model back ends** | The Anthropic and vLLM clients are tested against local stand-ins only. No API key was available, so **no real model has ever proposed a fix here**. All results above are recipes and deterministic tracing. |
| **Helm chart** | Structure checked by `deploy/deploytest`. Not linted with `helm`, not installed on a cluster. |
| **Docker image** | The Dockerfile was not built to completion here: build containers in the development sandbox have no network for `go mod download`. |
| Operator sign-in | One shared token. There is no per-user login and no GitHub OAuth. |
| Policy `pull_requests` | `max_open_per_repo`, `max_per_day`, `labels` and `reviewers` are applied. The daily limit counts a pull request updated in the last 24 hours like one opened, so it errs low. Labels and reviewers were tested against the fake GitHub only. |

## From the plan, not achievable in code

A first paid pilot, the merge rate and wrong-fix rate on customers' repositories, and time to first pull request after install all need real users.
