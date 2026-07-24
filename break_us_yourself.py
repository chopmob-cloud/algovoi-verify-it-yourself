#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AlgoVoi
"""Break us yourself — adversarial test suite for the AlgoVoi free verifier.

We already tried to forge, tamper, downgrade, and fuzz AlgoVoi evidence into passing
verification. This ships the whole suite so you can re-run every attack yourself.

  RESISTED        the attack failed (what you want to see)
  BROKEN / CRASH  the verifier accepted a forgery or crashed (please open an issue)
  EXPECTED-ACCEPT a documented property, not a flaw (see notes printed at the end)

Trust base: pqcrypto + rfc8785 (public libraries) + algovoi_verify.py. No AlgoVoi service.
The only network call is one fetch of the public key registry (or drop a local reg.json).

Run:  python3 break_us_yourself.py
"""
import base64, contextlib, copy, hashlib, io, json, os, random, shutil, tempfile, unicodedata, urllib.request
try:
    import algovoi_verify as V
    from pqcrypto.sign.falcon_1024 import generate_keypair, sign
except ImportError as _e:
    raise SystemExit(
        f"Missing dependency ({_e}). This suite reuses the verifier's trust base:\n"
        "    python3 -m venv .venv && . .venv/bin/activate   # Windows: .venv\\Scripts\\activate\n"
        "    pip install pqcrypto rfc8785\n"
        "    python3 break_us_yourself.py")

HERE = os.path.dirname(os.path.abspath(__file__))
REG_URL = "https://api.algovoi.co.uk/.well-known/algovoi-product-keys.json"
SAMPLE = os.path.join(HERE, "sample-evidence-pack")
R = []


def rec(cat, name, outcome, detail=""):
    R.append((cat, name, outcome, detail))


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def quiet(fn, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*a, **k)


def expect_reject(cat, name, accepted, expected=False):
    if expected:
        rec(cat, name, "EXPECTED-ACCEPT" if accepted else "ANOMALY")
    else:
        rec(cat, name, "BROKEN" if accepted else "RESISTED")


def wrap(payload, sig):
    return b64u(json.dumps({"payload": payload, "sig": b64u(sig)}).encode())


def mutate(raw):
    b = bytearray(raw)
    for _ in range(random.randint(1, 4)):
        i = random.randrange(len(b)); b[i] ^= 1 << random.randrange(8)
    return bytes(b)


# real AlgoVoi-signed evidence shipped in this repo
PK = base64.b64decode(open(os.path.join(SAMPLE, "public_key.b64")).read().strip())
# The pack ships its own key, so every verify_pack call below pins this kid out-of-band.
# Without an anchor each trial would sit at exit 3 and a key-substitution attack would
# read as "rejected" for the wrong reason.
SAMPLE_KID = hashlib.sha256(PK).hexdigest()[:16]
ARCH = json.load(open(os.path.join(SAMPLE, "archive_chain.json")))
ENV0 = ARCH[0]
PAYLOAD0, SIG0, _ = V.open_envelope(ENV0)


def registry_attacks(reg):
    def verifies(doc):
        p = os.path.join(HERE, "_atk_reg.json"); json.dump(doc, open(p, "w"))
        try:
            return quiet(V.verify_product_registry, p) == 0
        finally:
            os.remove(p)

    d = copy.deepcopy(reg); k = d["payload"]["algovoi_operated_keys"][0]
    k["public_key"] = ("A" if k["public_key"][0] != "A" else "B") + k["public_key"][1:]
    expect_reject("registry", "tamper signed payload", verifies(d))
    d = copy.deepcopy(reg); d["sig"] = ("A" if d["sig"][0] != "A" else "B") + d["sig"][1:]
    expect_reject("registry", "tamper signature", verifies(d))
    apk, _ = generate_keypair()
    d = copy.deepcopy(reg); d["public_key_pqclean_b64"] = base64.b64encode(apk).decode()
    expect_reject("registry", "substitute public key", verifies(d))
    d = copy.deepcopy(reg); d["kid"] = "deadbeefdeadbeef"
    expect_reject("registry", "kid != sha256(pubkey)", verifies(d))
    d = copy.deepcopy(reg); d["alg"] = "none"; d["sig"] = b64u(b"\x00" * 64)
    expect_reject("registry", "downgrade alg=none", verifies(d))
    apk, ask = generate_keypair()
    payload = copy.deepcopy(reg["payload"]); payload["algovoi_operated_keys"][0]["name"] = "ATTACKER"
    d = {"alg": "Falcon-1024", "kid": hashlib.sha256(apk).hexdigest()[:16], "payload": payload,
         "public_key_pqclean_b64": base64.b64encode(apk).decode(), "sig": b64u(sign(ask, V.jcs(payload)))}
    expect_reject("registry", "full re-sign w/ attacker key", verifies(d), expected=True)


def receipt_attacks():
    bad = copy.deepcopy(PAYLOAD0); bad["_x"] = "tampered"
    expect_reject("receipt", "tamper signed payload", quiet(V.verify_receipt, wrap(bad, SIG0), PK)[0])
    apk, _ = generate_keypair()
    expect_reject("receipt", "genuine receipt, wrong key", quiet(V.verify_receipt, ENV0, apk)[0])
    b = bytearray(SIG0); b[len(b) // 2] ^= 1
    expect_reject("receipt", "signature bit-flip", quiet(V.falcon_ok, PK, V.jcs(PAYLOAD0), bytes(b)))
    apk, ask = generate_keypair()
    expect_reject("receipt", "forge under attacker key", quiet(V.verify_receipt, wrap(PAYLOAD0, sign(ask, V.jcs(PAYLOAD0))), PK)[0])
    if len(ARCH) > 1:
        p1, _, _ = V.open_envelope(ARCH[1])
        if V.jcs(p1) != V.jcs(PAYLOAD0):
            expect_reject("receipt", "signature transplant A->B", quiet(V.falcon_ok, PK, V.jcs(p1), SIG0))


def pack_attacks():
    if quiet(V.verify_pack, SAMPLE, SAMPLE_KID) != 0:
        rec("pack", "baseline verifies", "ANOMALY"); return

    def trial(mut):
        d = tempfile.mkdtemp(); dst = os.path.join(d, "p"); shutil.copytree(SAMPLE, dst)
        mut(dst); acc = quiet(V.verify_pack, dst, SAMPLE_KID) == 0; shutil.rmtree(d, ignore_errors=True); return acc

    def t1(p):
        f = os.path.join(p, "archive_chain.json"); b = open(f, "rb").read(); i = len(b) // 2
        open(f, "wb").write(b[:i] + bytes([b[i] ^ 1]) + b[i + 1:])
    expect_reject("pack", "tamper archive chain", trial(t1))

    def t2(p):
        apk, _ = generate_keypair()
        open(os.path.join(p, "public_key.b64"), "w").write(base64.b64encode(apk).decode())
    expect_reject("pack", "swap in attacker public key", trial(t2))


def fuzz_attacks():
    cases = {"empty string": "", "not base64": "!!!not-b64!!!",
             "b64 of non-JSON": b64u(b"\xff\x00garbage"), "b64 of JSON array": b64u(b"[1,2,3]"),
             "truncated envelope": b64u(b'{"payload":{"a":1},"sig":"AA'),
             "2 MB payload": b64u(json.dumps({"x": "A" * 2_000_000}).encode())}
    for n, env in cases.items():
        try:
            rec("fuzz", n, "BROKEN" if quiet(V.verify_receipt, env, PK)[0] else "RESISTED")
        except Exception as e:
            rec("fuzz", n, "CRASH", type(e).__name__)
    try:
        ok = quiet(V.verify_receipt, b64u(("[" * 4000 + "]" * 4000).encode()), PK)[0]
        rec("fuzz", "deeply-nested JSON x4000", "BROKEN" if ok else "RESISTED")
    except RecursionError:
        rec("fuzz", "deeply-nested JSON x4000", "CRASH", "uncaught RecursionError")
    except Exception as e:
        rec("fuzz", "deeply-nested JSON x4000", "RESISTED", f"handled {type(e).__name__}")


def property_fuzz(reg, iters=3000):
    p0 = V.jcs(PAYLOAD0); raw = V._b64u(ENV0); forge = cosm = cr = 0
    for _ in range(iters):
        try:
            ok, pl = quiet(V.verify_receipt, b64u(mutate(raw)), PK)
            if ok:
                forge += 1 if V.jcs(pl) != p0 else 0
                cosm += 0 if V.jcs(pl) != p0 else 1
        except Exception:
            cr += 1
    rec("deep-fuzz", f"receipt random-mutation x{iters}", "BROKEN" if forge else "RESISTED",
        f"{forge} forgeries, {cosm} cosmetic-accepts, {cr} handled")
    if reg:
        p0r = V.jcs(reg["payload"]); rawr = json.dumps(reg).encode(); forge = cosm = cr = 0
        p = os.path.join(HERE, "_fz.json")
        for _ in range(iters):
            try:
                open(p, "wb").write(mutate(rawr))
                if quiet(V.verify_product_registry, p) == 0:
                    d = json.load(open(p))
                    forge += 1 if V.jcs(d["payload"]) != p0r else 0
                    cosm += 0 if V.jcs(d["payload"]) != p0r else 1
            except Exception:
                cr += 1
        if os.path.exists(p):
            os.remove(p)
        rec("deep-fuzz", f"registry random-mutation x{iters}", "BROKEN" if forge else "RESISTED",
            f"{forge} forgeries, {cosm} cosmetic-accepts, {cr} handled")
    msg = V.jcs(PAYLOAD0); forge = 0
    for _ in range(1500):
        bit = random.randrange(len(SIG0) * 8); b = bytearray(SIG0); b[bit // 8] ^= 1 << (bit % 8)
        if quiet(V.falcon_ok, PK, msg, bytes(b)):
            forge += 1
    rec("deep-fuzz", "signature bit-flip sweep x1500", "BROKEN" if forge else "RESISTED", f"{forge} forgeries")


def canon():
    apk, ask = generate_keypair()
    nfc = unicodedata.normalize("NFC", "é"); nfd = unicodedata.normalize("NFD", "é")
    s = sign(ask, V.jcs({"s": nfc}))
    expect_reject("canon", "unicode NFC vs NFD not conflated", quiet(V.falcon_ok, apk, V.jcs({"s": nfd}), s))
    s2 = sign(ask, V.jcs({"n": 1}))
    same = quiet(V.falcon_ok, apk, V.jcs({"n": 1.0}), s2)
    rec("canon", "JCS number 1 vs 1.0", "ACCEPTED" if same else "RESISTED",
        "informational: same canonical form per RFC 8785")


def main():
    if quiet(V.verify_pack, SAMPLE, SAMPLE_KID) != 0:
        print("sample-evidence-pack does not verify — clone the repo cleanly and retry."); return 2
    reg = None
    try:
        local = os.path.join(HERE, "reg.json")
        if os.path.exists(local):
            reg = json.load(open(local, encoding="utf-8"))
        else:
            req = urllib.request.Request(REG_URL, headers={"User-Agent": "Mozilla/5.0 (break-us-yourself)"})
            reg = json.loads(urllib.request.urlopen(req, timeout=20).read().decode())
        registry_attacks(reg)
    except Exception as e:
        rec("registry", "fetch live registry", "SKIP",
            f"{type(e).__name__} — run: curl -s {REG_URL} -o reg.json && python3 break_us_yourself.py")
    receipt_attacks(); pack_attacks(); fuzz_attacks(); canon(); property_fuzz(reg)

    w = max(len(n) for _, n, _, _ in R)
    print("=" * 78)
    print("  BREAK US YOURSELF — adversarial suite vs the AlgoVoi free verifier")
    print("=" * 78)
    cur = None
    for cat, name, outcome, detail in R:
        if cat != cur:
            print(f"\n[{cat}]"); cur = cat
        mark = {"RESISTED": "ok ", "BROKEN": "XX ", "CRASH": "!! ", "ANOMALY": "!! ",
                "EXPECTED-ACCEPT": "-- ", "ACCEPTED": "~~ ", "SKIP": ".. "}.get(outcome, "?? ")
        print(f"  {mark}{name:<{w}}  {outcome}" + (f"   ({detail})" if detail else ""))
    broken = [r for r in R if r[2] in ("BROKEN", "CRASH", "ANOMALY")]
    print("\n" + "=" * 78)
    print(f"  {len(broken)} succeeded, "
          f"{sum(1 for r in R if r[2] == 'RESISTED')} resisted, "
          f"{sum(1 for r in R if r[2] == 'EXPECTED-ACCEPT')} expected-accept, "
          f"{sum(1 for r in R if r[2] == 'ACCEPTED')} informational")
    print("=" * 78)
    print("""
  Notes on the non-breaks:
   - 'full re-sign w/ attacker key' is ACCEPTED by design: the registry is self-signed,
     so anyone can produce a valid-looking one with THEIR key. You anchor identity to the
     TLS domain (api.algovoi.co.uk) or a pinned key fingerprint; the signature proves
     everything from that anchor forward (true of every signature system, X.509 included).
   - 'cosmetic-accepts' are envelopes re-serialized with different whitespace: the SIGNED
     content is unchanged, so they correctly still verify. The meaning cannot be altered.
   - 'JCS number 1 vs 1.0' share a canonical form per RFC 8785. Standard, not a flaw.

  Found a real BROKEN? Please open an issue; that's exactly what this suite is for.""")
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
