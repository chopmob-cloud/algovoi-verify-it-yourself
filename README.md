# AlgoVoi — Verify It Yourself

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
(exit 1), then `ALL EVIDENCE VERIFIED` for the bundled pack.

## What it proves

- the registry was signed by the holder of the key published at `api.algovoi.co.uk`, whose `kid` is
  a SHA-256 fingerprint of that key
- the evidence is genuine, unaltered, and offline-verifiable into the post-quantum era (Falcon-1024)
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
python3 algovoi_verify.py pack sample-evidence-pack
```

It prints `ALL EVIDENCE VERIFIED`. The pack holds an archive receipt, an access-log chain, and a
post-quantum timestamp chain, all Falcon-1024 signed. Change one byte of any chain file and re-run —
it fails at exactly that entry.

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
