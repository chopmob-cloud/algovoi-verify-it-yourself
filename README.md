# AlgoVoi — Verify It Yourself

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

**Don't trust AlgoVoi. Verify us.** In five minutes, prove on your own machine that AlgoVoi's
agentic payment receipts and evidence are genuine, post-quantum signed, and tamper-evident — offline, with **no AlgoVoi code in
your trust base**. This is the offline-verifiable x402 agentic payment receipt audit path: same JCS (RFC 8785) substrate, Falcon-1024 signed, re-derivable from the canonical bytes alone.

## Run it

```bash
git clone https://github.com/chopmob-cloud/algovoi-verify-it-yourself.git
cd algovoi-verify-it-yourself
bash verify_it_yourself.sh
```

The script installs its two-library trust base (`pqcrypto` + `rfc8785`) into a throwaway venv,
fetches AlgoVoi's live signed key registry, verifies every Falcon-1024 signature offline, then
changes one character of a signed key and shows the signature catch it. Finally it verifies a
bundled, genuine signed evidence pack — fully offline, no network.

Expected: `PRODUCT REGISTRY VERIFIED` (exit 0), then after tampering `REGISTRY VERIFICATION FAILED`
(exit 1), then `ALL EVIDENCE VERIFIED AND ANCHORED to kid 369b7f6a2d15f0f4` for the bundled pack.

## What it proves

- the registry was signed by the holder of the key published at `api.algovoi.co.uk`, whose `kid` is
  a SHA-256 fingerprint of that key
- the evidence is unaltered and offline-verifiable into the post-quantum era (Falcon-1024), and,
  when you pass the signer fingerprint you pinned out-of-band, that it was signed by that key
- a single altered byte is caught, at exactly that entry
- key-rotation lineage is cross-signed, so a long-lived anchor's succession is provable

## What it does NOT prove

It does not prove, by signature alone, that the key is AlgoVoi's. You anchor that key the way you
anchor any signer: by the TLS domain you fetched it from (`api.algovoi.co.uk`), or by pinning the
fingerprint `cf36870dd671f95a` out-of-band. The signature then proves everything from that anchor
forward — true of every signature system, X.509 included. It proves the record is the authentic,
unaltered thing AlgoVoi signed, not that its contents are true, and not real-time revocation.

## The included trust sample

This repo ships a real, signed evidence pack in [`sample-evidence-pack/`](sample-evidence-pack) so you
can verify the full evidence path, not just the key registry:

```bash
python3 algovoi_verify.py pack sample-evidence-pack 369b7f6a2d15f0f4
```

It prints `ALL EVIDENCE VERIFIED AND ANCHORED to kid 369b7f6a2d15f0f4`. The pack holds an archive
receipt, an access-log chain, and a post-quantum timestamp chain, all Falcon-1024 signed. Change one
byte of any chain file and re-run — it fails at exactly that entry.

That trailing `kid` is the anchor, and it is not decoration. A pack carries its own public key, so
the signatures alone prove the pack is internally consistent, not who produced it: anyone can
generate a keypair and build a fabricated pack that verifies perfectly against itself. Drop the
argument and the verifier says so plainly rather than claiming more than it can:

```
$ python3 algovoi_verify.py pack sample-evidence-pack
RESULT: ALL EVIDENCE INTACT, KEY NOT ANCHORED — signed by kid 369b7f6a2d15f0f4, which this
artifact supplied itself. Re-run with the kid you pinned out-of-band to prove authenticity.
$ echo $?
3
```

| Exit | Meaning |
|---|---|
| `0` | every signature and hash-link re-derived **and** the key matched the kid you pinned |
| `1` | verification failed: bad signature, broken chain, or the kid did not match |
| `2` | usage error, or the artifact was not recognised |
| `3` | cryptographically intact, but the key is self-asserted — you passed no expected kid |

A receipt or a chain has no such gap, because you hand the verifier the public key yourself. Treat
`3` as "not yet evidence": it is the correct answer for an unanchored pack, and it must never be
scripted as success.

The pack is signed with a demo key included in the pack and holds a synthetic record (no customer
data), so it demonstrates the verification and tamper-evidence mechanics end to end. AlgoVoi's
*identity* is what the live registry above anchors; evidence signed by AlgoVoi's production keys is
what you generate and verify in a pilot.

## Try to break it yourself

Verifying is easy. Breaking should be impossible — so we ship the adversarial suite we ran on
ourselves and invite you to re-run it:

```bash
. .venv/bin/activate          # reuse the trust base from verify_it_yourself.sh
                              # Windows: .venv\Scripts\activate
python3 break_us_yourself.py
```

It throws forgery, tampering, key-substitution, downgrade-to-`alg=none`, signature bit-flips,
cross-key forgery, chain/pack splicing, canonicalisation tricks (Unicode NFC/NFD, number forms),
and thousands of randomised byte-mutations at the verifier — using only `pqcrypto` + `rfc8785`,
no AlgoVoi service. Every attack should print `RESISTED`.

The two non-breaks it reports are documented, not flaws: a registry re-signed with an *attacker's*
key is accepted (it's self-signed — anchor identity by TLS or a pinned fingerprint), and an envelope
re-serialised with different whitespace still verifies (the *signed content* is unchanged). A real
`BROKEN`? Please open an issue — that's what the suite is for.

## Verify your own evidence

```bash
python3 algovoi_verify.py receipt receipt.txt public_key.b64
python3 algovoi_verify.py chain   access_chain.json public_key.b64
python3 algovoi_verify.py pack    ./evidence-pack/
python3 algovoi_verify.py keys    rotation_proofs.json
```

Talk pilot: pilot@algovoi.co.uk · https://docs.algovoi.co.uk/verifiable-archive

Docs: [Offline-verifiable receipts](https://docs.algovoi.co.uk/offline-verifiable-receipts) · [Verifiable x402 receipt](https://docs.algovoi.co.uk/verifiable-x402-receipt) · [No-PII compliance receipt](https://docs.algovoi.co.uk/no-pii-compliance-receipt)

---
Licensed under Apache-2.0 (see `LICENSE`).

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-audit-verifier`](https://github.com/chopmob-cloud/algovoi-audit-verifier): the standalone audit-bundle verifier behind verify.algovoi.co.uk
- [`algovoi-substrate-pqc`](https://github.com/chopmob-cloud/algovoi-substrate-pqc): the substrate-author layer for JCS plus PQC integration
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): the cross-language JCS conformance vector sets
- [`algovoi-reseal-verify`](https://github.com/chopmob-cloud/algovoi-reseal-verify): the offline reseal verifier that triages classical signatures
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-agent-guard`](https://github.com/chopmob-cloud/algovoi-agent-guard): The budget your agent can't raise: human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-guard-ts`](https://github.com/chopmob-cloud/algovoi-agent-guard-ts): The budget your agent can't raise - human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): Open agentic payment security test suite for x402 agents
<!-- related:end -->
