# Pledge records

A record is the evidence for one result. It is JSON, and it is signed.

```json
{
  "pledge_version": "1",
  "id": "plg_06H3VF4RCC71PZQCC94BZ8E6SM",
  "repo": "acme/payments",
  "commit_before": "…",
  "commit_after": "…",
  "endpoint": {"stack": "nginx", "version": "1.29.8", "tls_library": "OpenSSL 3.5.5", "file": "deploy/nginx.conf", "line": 41},
  "finding": "KX-PINNED-CLASSICAL",
  "status": "fixed",
  "policy": {"baseline": "nsa-2026-12", "profile": "aligned", "tls12": "keep"},
  "recipe": "nginx-kx@1.0.0",
  "image_digest": "sha256:…",
  "harness_version": "…",
  "tests": [{"id": "T1", "before": "X25519", "after": "X25519MLKEM768", "pass": true}],
  "transcripts_sha256": "…",
  "created_at": "2026-12-03T21:08:19Z",
  "signature": {"alg": "ML-DSA-65", "key_id": "pledge-1", "value": "…"}
}
```

## What the signature covers

The record without its `signature` member, written as compact JSON with object keys sorted and no HTML escaping. The signature is ML-DSA-65 (FIPS 204) with the context string `pledge-record-v1`. Any implementation of FIPS 204 can check it.

```bash
pledge record verify -pub signing.key.pub record.json
```

## What a record does and does not say

It says that the named tests gave the named results against the image with that digest, built from that commit, and that the holder of the signing key attests to it.

It does not say the production deployment matches the tested image. When a service could not be started whole, the `rig` field says what was tested instead, for example the TLS directives in a minimal configuration on a stock image.

Records are never changed after they are written. A new run writes a new record.
