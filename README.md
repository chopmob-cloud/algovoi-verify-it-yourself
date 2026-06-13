# AlgoVoi — Verify It Yourself

**Don't trust AlgoVoi. Verify us.** In five minutes, prove on your own machine that AlgoVoi's
evidence is genuine, post-quantum signed, and tamper-evident — offline, with **no AlgoVoi code in
your trust base**.

## Run it

```bash
git clone https://github.com/chopmob-cloud/algovoi-verify-it-yourself.git
cd algovoi-verify-it-yourself
bash verify_it_yourself.sh
```

The script installs its two-library trust base (`pqcrypto` + `rfc8785`) into a throwaway venv,
fetches AlgoVoi's live signed key registry, verifies every Falcon-1024 signature offline, then
changes one character of a signed key and shows the signature catch it.

Expected: `PRODUCT REGISTRY VERIFIED` (exit 0), then after tampering `REGISTRY VERIFICATION FAILED`
(exit 1).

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

## Verify your own evidence

```bash
python3 algovoi_verify.py receipt receipt.txt public_key.b64
python3 algovoi_verify.py chain   access_chain.json public_key.b64
python3 algovoi_verify.py pack    ./evidence-pack/
python3 algovoi_verify.py keys    rotation_proofs.json
```

Talk pilot: pilot@algovoi.co.uk · https://docs.algovoi.co.uk/verifiable-archive

---
Licensed under Apache-2.0 (see `LICENSE`).
