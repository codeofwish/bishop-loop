#!/usr/bin/env python3
"""
BishopLoop run log: a tamper-evident, signed record of everything an agent loop does.

Every step (goal, prompt, tool call, result, check, decision) is appended as one JSON line.
Each line carries the SHA-256 hash of the line before it, so changing or removing any step
breaks every hash after it. `seal` signs the last hash with Ed25519, so anyone holding the
run folder can check, without trusting whoever ran it, that the log is complete and unchanged.

Standard library only (Ed25519 is implemented below from RFC 8032), Python 3.8+.

  runlog.py new    --goal "..."  [--checks "..."] [--allow "..."]   -> prints run id
  runlog.py add    RUN KIND [--text "..." | --file PATH] [--actor NAME]
  runlog.py seal   RUN
  runlog.py verify RUN_DIR_OR_ID [--pubkey HEX]
  runlog.py show   RUN
  runlog.py forget RUN                (deletes the run, writes a signed deletion receipt)
  runlog.py key                       (prints this machine's public key)
  runlog.py redact [--text "..."]     (prints text with secrets masked; reads stdin if no --text)

Runs live in ./.bishop-loop/runs/<id>/ ; the signing key in ~/.bishop-loop/signing.key.
What a valid seal proves: the log was not changed after it was written, by anyone without
the key. It does not prove a model provider ran the model it claims; that needs verifiable
inference (zero-knowledge proofs or trusted hardware), which is an open research problem.
"""
import argparse, datetime, hashlib, json, os, re, secrets, shutil, sys

KINDS = {"goal", "checks", "permissions", "plan", "prompt", "model", "tool", "result",
         "check", "decision", "note", "blocked", "end"}
ROOT = os.path.join(os.getcwd(), ".bishop-loop")
RUNS = os.path.join(ROOT, "runs")
RECEIPTS = os.path.join(ROOT, "receipts")
KEYDIR = os.path.join(os.path.expanduser("~"), ".bishop-loop")
KEYFILE = os.path.join(KEYDIR, "signing.key")

# ---------------------------------------------------------------- Ed25519 (RFC 8032, section 5.1)
p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)

def _sha512(b): return hashlib.sha512(b).digest()
def _inv(x): return pow(x, p - 2, p)

def _recover_x(y, sign):
    if y >= p: return None
    x2 = (y * y - 1) * _inv(d * y * y + 1) % p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0: x = x * I % p
    if (x * x - x2) % p != 0: return None
    if (x & 1) != sign: x = p - x
    return x

_gy = 4 * _inv(5) % p
_gx = _recover_x(_gy, 0)
G = (_gx, _gy, 1, _gx * _gy % p)

def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G_, H = B - A, D - C, D + C, B + A
    return (E * F % p, G_ * H % p, F * G_ % p, E * H % p)

def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P); s >>= 1
    return Q

def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0

def _compress(P):
    zi = _inv(P[2]); x = P[0] * zi % p; y = P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")

def _decompress(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, "little"); sign = y >> 255; y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)

def _expand(secret):
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8; a |= 1 << 254
    return a, h[32:]

def ed25519_public(secret):
    a, _ = _expand(secret)
    return _compress(_mul(a, G))

def ed25519_sign(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    R = _compress(_mul(r, G))
    h = int.from_bytes(_sha512(R + A + msg), "little") % L
    return R + int.to_bytes((r + h * a) % L, 32, "little")

def ed25519_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64: return False
    A = _decompress(public); R = _decompress(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L: return False
    h = int.from_bytes(_sha512(sig[:32] + public + msg), "little") % L
    return _eq(_mul(s, G), _add(R, _mul(h, A)))

# ---------------------------------------------------------------- secrets never reach the log
_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[PRIVATE_KEY]"),
    (re.compile(r"\b(sk|rk|pk)-[A-Za-z0-9_\-]{16,}"), "[API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"), "[API_KEY]"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_\-]{20,}"), "[API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"), "[TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"), "[TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "[JWT]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "[EMAIL]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[NUMBER]"),
]

def redact(text):
    for rx, rep in _PATTERNS:
        text = rx.sub(rep, text)
    return text

# ---------------------------------------------------------------- helpers
def _now(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
def _canon(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def _sha(b): return hashlib.sha256(b).hexdigest()

def _key():
    if not os.path.exists(KEYFILE):
        os.makedirs(KEYDIR, exist_ok=True)
        with open(KEYFILE, "w") as f: f.write(secrets.token_hex(32))
        try: os.chmod(KEYFILE, 0o600)
        except OSError: pass
    with open(KEYFILE) as f: sk = bytes.fromhex(f.read().strip())
    return sk, ed25519_public(sk)

def _run_dir(run):
    path = run if os.path.isdir(run) else os.path.join(RUNS, run)
    if not os.path.isdir(path): sys.exit(f"no such run: {run}")
    return path

def _read(path):
    lines = []
    with open(os.path.join(path, "log.jsonl"), encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            raw = raw.strip()
            if raw:
                try: lines.append(json.loads(raw))
                except ValueError: sys.exit(f"line {n} is not valid JSON")
    return lines

def _append(path, kind, actor, text):
    if kind not in KINDS: sys.exit(f"kind must be one of: {', '.join(sorted(KINDS))}")
    if os.path.exists(os.path.join(path, "seal.json")): sys.exit("this run is sealed; start a new run")
    lines = _read(path) if os.path.exists(os.path.join(path, "log.jsonl")) else []
    clean = redact(text)
    entry = {"i": len(lines), "t": _now(), "kind": kind, "actor": actor,
             "text": clean, "text_sha256": _sha(clean.encode()),
             "prev": lines[-1]["hash"] if lines else "0" * 64}
    entry["hash"] = _sha(_canon(entry))
    with open(os.path.join(path, "log.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry

def _check_chain(lines):
    prev = "0" * 64
    for n, e in enumerate(lines):
        body = {k: v for k, v in e.items() if k != "hash"}
        if e.get("i") != n: return f"step {n}: numbering broken (a step was removed or reordered)"
        if e.get("prev") != prev: return f"step {n}: does not follow step {n - 1}"
        if _sha(_canon(body)) != e.get("hash"): return f"step {n}: content changed after it was written"
        if _sha(e.get("text", "").encode()) != e.get("text_sha256"): return f"step {n}: text changed"
        prev = e["hash"]
    return None

# ---------------------------------------------------------------- commands
def cmd_new(a):
    run = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    path = os.path.join(RUNS, run); os.makedirs(path)
    _, pk = _key()
    with open(os.path.join(path, "run.json"), "w") as f:
        json.dump({"run": run, "created": _now(), "public_key": pk.hex()}, f, indent=1)
    _append(path, "goal", "user", a.goal)
    if a.checks: _append(path, "checks", "user", a.checks)
    if a.allow: _append(path, "permissions", "user", a.allow)
    print(run)

def cmd_add(a):
    text = a.text if a.text is not None else (open(a.file, encoding="utf-8").read() if a.file else sys.stdin.read())
    e = _append(_run_dir(a.run), a.kind, a.actor, text)
    print(f"step {e['i']} {e['kind']} {e['hash'][:12]}")

def cmd_seal(a):
    path = _run_dir(a.run); lines = _read(path)
    err = _check_chain(lines)
    if err: sys.exit("cannot seal, the log is already broken: " + err)
    sk, pk = _key()
    run = json.load(open(os.path.join(path, "run.json")))
    if run["public_key"] != pk.hex(): sys.exit("this run was started with a different key")
    claim = {"run": run["run"], "steps": len(lines), "last_hash": lines[-1]["hash"], "sealed": _now(), "public_key": pk.hex()}
    seal = dict(claim, signature=ed25519_sign(sk, _canon(claim)).hex())
    with open(os.path.join(path, "seal.json"), "w") as f: json.dump(seal, f, indent=1)
    print(f"sealed {run['run']}: {len(lines)} steps, key {pk.hex()[:16]}")

def cmd_verify(a):
    path = _run_dir(a.run); lines = _read(path)
    err = _check_chain(lines)
    if err: print("FAIL", err); sys.exit(1)
    sp = os.path.join(path, "seal.json")
    if not os.path.exists(sp):
        print(f"CHAIN OK, NOT SEALED: {len(lines)} steps link correctly, but nothing is signed yet"); sys.exit(2)
    seal = json.load(open(sp)); sig = bytes.fromhex(seal.pop("signature"))
    if seal["steps"] != len(lines) or seal["last_hash"] != lines[-1]["hash"]:
        print("FAIL steps were added or removed after sealing"); sys.exit(1)
    pk = bytes.fromhex(seal["public_key"])
    if a.pubkey and a.pubkey.lower() != pk.hex():
        print("FAIL sealed by a different key than the one you trust"); sys.exit(1)
    if not ed25519_verify(pk, _canon(seal), sig):
        print("FAIL signature does not match"); sys.exit(1)
    who = "your trusted key" if a.pubkey else f"key {pk.hex()[:16]} (pass --pubkey to pin who you trust)"
    print(f"VERIFIED {seal['run']}: {len(lines)} steps, unchanged since sealing, signed by {who}")

def cmd_show(a):
    for e in _read(_run_dir(a.run)):
        first = e["text"].splitlines()[0] if e["text"] else ""
        print(f"{e['i']:>3} {e['kind']:<11} {e['actor']:<10} {first[:90]}")

def cmd_forget(a):
    path = _run_dir(a.run); lines = _read(path)
    run = json.load(open(os.path.join(path, "run.json")))["run"]
    sk, pk = _key()
    claim = {"run": run, "steps": len(lines), "last_hash": lines[-1]["hash"] if lines else None,
             "deleted": _now(), "public_key": pk.hex(), "statement": "all files of this run were deleted from this folder"}
    shutil.rmtree(path)
    if os.path.exists(path): sys.exit("could not delete the run folder")
    os.makedirs(RECEIPTS, exist_ok=True)
    receipt = dict(claim, signature=ed25519_sign(sk, _canon(claim)).hex())
    with open(os.path.join(RECEIPTS, run + ".json"), "w") as f: json.dump(receipt, f, indent=1)
    print(f"forgot {run}; signed receipt in .bishop-loop/receipts/{run}.json")

def cmd_key(a):
    print(_key()[1].hex())

def cmd_redact(a):
    print(redact(a.text if a.text is not None else sys.stdin.read()))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("new"); s.add_argument("--goal", required=True); s.add_argument("--checks"); s.add_argument("--allow"); s.set_defaults(f=cmd_new)
    s = sp.add_parser("add"); s.add_argument("run"); s.add_argument("kind"); s.add_argument("--text"); s.add_argument("--file"); s.add_argument("--actor", default="agent"); s.set_defaults(f=cmd_add)
    for name, f in (("seal", cmd_seal), ("show", cmd_show), ("forget", cmd_forget)):
        s = sp.add_parser(name); s.add_argument("run"); s.set_defaults(f=f)
    s = sp.add_parser("verify"); s.add_argument("run"); s.add_argument("--pubkey"); s.set_defaults(f=cmd_verify)
    s = sp.add_parser("key"); s.set_defaults(f=cmd_key)
    s = sp.add_parser("redact"); s.add_argument("--text"); s.set_defaults(f=cmd_redact)
    a = ap.parse_args(); a.f(a)

if __name__ == "__main__":
    main()
