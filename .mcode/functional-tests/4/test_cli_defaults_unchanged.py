"""Defaults and outputs are unchanged after milestone 4: the CLIs with default
settings (no policy overrides) behave like the baseline code."""
import subprocess

from m4cli import (DES, JAVA, LIST_ALGOS, decrypt, digest_cli, encrypt, golden_des, ok,
                   run_java, verify_salted_b64)

PW = "ftrun4-pw"


class TestPbeDefaults:

    def test_default_encrypt_decrypt_round_trip(self):
        e = encrypt("ftrun4 hello", PW)
        assert ok(e), e.stderr
        d = decrypt(e.stdout.strip(), PW)
        assert ok(d) and d.stdout.strip() == "ftrun4 hello", d.stderr

    def test_default_output_is_des_layout_no_iv(self):
        """Default = PBEWithMD5AndDES, 8-byte salt, no IV: base64(salt(8)||cipher(8n)),
        and it decrypts with an explicit algorithm=PBEWithMD5AndDES."""
        import base64
        e = encrypt("abc", PW)
        assert ok(e), e.stderr
        raw = base64.b64decode(e.stdout.strip())
        assert len(raw) == 16, len(raw)
        d = decrypt(e.stdout.strip(), PW, ["algorithm=" + DES])
        assert ok(d) and d.stdout.strip() == "abc", d.stderr

    def test_default_decrypts_baseline_golden_ciphertext(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"])
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_default_decrypt_wrong_password_fails_cleanly(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"] + "-wrong")
        assert d.returncode == 0
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr


class TestDigestDefaults:

    def test_default_digest_is_md5_1000_salt8(self):
        r = digest_cli("ftrun4-digest")
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "ftrun4-digest", 8, 1000)


class TestListAlgorithms:

    def test_list_algorithms_unchanged(self, ft4):
        r = run_java(LIST_ALGOS, ["listAlgorithms.sh"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        oracle = subprocess.run([JAVA, "-cp", ft4["classes"], "ftrun4.FtLegacyAlgorithmList"],
                                capture_output=True, text=True, check=True)
        assert r.stdout == oracle.stdout
        assert "PBEWITHMD5ANDDES" in r.stdout and "SHA-256" in r.stdout
