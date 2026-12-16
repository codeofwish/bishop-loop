"""Tests for runlog.py: Ed25519 against RFC 8032 test vectors, and tamper detection end to end."""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "bishop-loop", "scripts", "runlog.py")
sys.path.insert(0, os.path.dirname(SCRIPT))
import runlog  # noqa: E402

# RFC 8032, section 7.1, tests 1 to 3
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]

class Ed25519(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for sk, pk, msg, sig in VECTORS:
            sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
            self.assertEqual(runlog.ed25519_public(sk), pk)
            self.assertEqual(runlog.ed25519_sign(sk, msg), sig)
            self.assertTrue(runlog.ed25519_verify(pk, msg, sig))
            self.assertFalse(runlog.ed25519_verify(pk, msg + b"x", sig))
            bad = bytearray(sig); bad[0] ^= 1
            self.assertFalse(runlog.ed25519_verify(pk, msg, bytes(bad)))

class RunLog(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.home = tempfile.mkdtemp()
        self.env = dict(os.environ, HOME=self.home, USERPROFILE=self.home)

    def run_cmd(self, *args, ok=True):
        r = subprocess.run([sys.executable, SCRIPT, *args], cwd=self.dir, env=self.env, capture_output=True, text=True)
        if ok: self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def make_run(self):
        run = self.run_cmd("new", "--goal", "find 3 leads", "--checks", "website loads; sector matches").stdout.strip()
        self.run_cmd("add", run, "prompt", "--text", "search with key sk-abcdefghijklmnopqrstuvwxyz123456 for a@b.com")
        self.run_cmd("add", run, "result", "--text", "3 leads found")
        self.run_cmd("add", run, "check", "--text", "PASS website loads")
        return run, os.path.join(self.dir, ".bishop-loop", "runs", run)

    def test_secrets_never_logged(self):
        run, path = self.make_run()
        log = open(os.path.join(path, "log.jsonl")).read()
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz", log)
        self.assertNotIn("a@b.com", log)
        self.assertIn("[API_KEY]", log)

    def test_seal_and_verify(self):
        run, _ = self.make_run()
        self.run_cmd("seal", run)
        out = self.run_cmd("verify", run).stdout
        self.assertIn("VERIFIED", out)
        pk = self.run_cmd("key").stdout.strip()
        self.assertIn("your trusted key", self.run_cmd("verify", run, "--pubkey", pk).stdout)
        self.assertNotEqual(self.run_cmd("verify", run, "--pubkey", "00" * 32, ok=False).returncode, 0)
        self.assertNotEqual(self.run_cmd("add", run, "note", "--text", "late", ok=False).returncode, 0)

    def test_edit_is_caught(self):
        run, path = self.make_run(); self.run_cmd("seal", run)
        f = os.path.join(path, "log.jsonl"); lines = open(f).read().splitlines()
        e = json.loads(lines[2]); e["text"] = "30 leads found"; lines[2] = json.dumps(e)
        open(f, "w").write("\n".join(lines) + "\n")
        r = self.run_cmd("verify", run, ok=False)
        self.assertEqual(r.returncode, 1); self.assertIn("FAIL", r.stdout)

    def test_rehashed_edit_is_caught_by_signature(self):
        run, path = self.make_run(); self.run_cmd("seal", run)
        f = os.path.join(path, "log.jsonl"); lines = [json.loads(x) for x in open(f).read().splitlines()]
        lines[3]["text"] = "PASS everything"
        prev = lines[2]["hash"]
        for e in lines[3:]:   # an attacker recomputes every hash after the edit
            e["text_sha256"] = runlog._sha(e["text"].encode()); e["prev"] = prev
            e["hash"] = runlog._sha(runlog._canon({k: v for k, v in e.items() if k != "hash"})); prev = e["hash"]
        open(f, "w").write("".join(json.dumps(e) + "\n" for e in lines))
        r = self.run_cmd("verify", run, ok=False)
        self.assertEqual(r.returncode, 1); self.assertIn("added or removed after sealing", r.stdout)

    def test_removed_step_is_caught(self):
        run, path = self.make_run()
        f = os.path.join(path, "log.jsonl"); lines = open(f).read().splitlines()
        open(f, "w").write("\n".join(lines[:1] + lines[2:]) + "\n")
        self.assertEqual(self.run_cmd("verify", run, ok=False).returncode, 1)

    def test_forget_writes_signed_receipt(self):
        run, path = self.make_run()
        self.run_cmd("forget", run)
        self.assertFalse(os.path.exists(path))
        rec = json.load(open(os.path.join(self.dir, ".bishop-loop", "receipts", run + ".json")))
        sig = bytes.fromhex(rec.pop("signature"))
        self.assertTrue(runlog.ed25519_verify(bytes.fromhex(rec["public_key"]), runlog._canon(rec), sig))

if __name__ == "__main__":
    unittest.main(verbosity=2)
