"""PBE CLI behaviour with no policy configured: built-in pbe.default values
(PBEWithMD5AndDES, 1000 iterations, 8-byte salt, no IV) and explicit CLI
algorithms must behave exactly as before Milestone 2."""
import base64

import pytest

from m2cli import (AES, RANDOM_IV, ZERO_SALT, decrypt, encrypt, golden_aes, golden_des, ok)


class TestDefaultRoundTrip:

    def test_default_round_trip(self):
        e = encrypt("m2-default-rt", "ftrun2-pw")
        assert ok(e), e.stderr
        raw = base64.b64decode(e.stdout.strip())
        # 8-byte random salt + one 8-byte DES block for a 13-byte plaintext -> 8 + 16
        assert len(raw) == 24, len(raw)
        d = decrypt(e.stdout.strip(), "ftrun2-pw")
        assert ok(d) and d.stdout.strip() == "m2-default-rt", d.stderr

    def test_default_salt_is_random(self):
        a = encrypt("same-input", "ftrun2-pw")
        b = encrypt("same-input", "ftrun2-pw")
        assert ok(a) and ok(b)
        assert a.stdout.strip() != b.stdout.strip()

    def test_builtin_default_is_md5des_1000(self):
        """With a fixed (zero) salt the default output must be byte-identical to an
        explicit PBEWithMD5AndDES / 1000 iterations encryption."""
        d = encrypt("m2-builtin", "ftrun2-pw", [ZERO_SALT])
        x = encrypt("m2-builtin", "ftrun2-pw",
                    [ZERO_SALT, "algorithm=PBEWithMD5AndDES", "keyObtentionIterations=1000"])
        assert ok(d) and ok(x), d.stderr + x.stderr
        assert d.stdout.strip() == x.stdout.strip()
        t = encrypt("m2-builtin", "ftrun2-pw", [ZERO_SALT, "algorithm=PBEWithSHA1AndDESede"])
        assert ok(t) and t.stdout.strip() != d.stdout.strip()

    def test_golden_default_ciphertext_decrypts(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"])
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_golden_default_wrong_password_rejected(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["wrong_password"])
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr


class TestExplicitAlgorithms:

    @pytest.mark.parametrize("alg", ["PBEWithMD5AndTripleDES", "PBEWithSHA1AndDESede",
                                     "PBEWithSHA1AndRC2_40"])
    def test_explicit_algorithm_round_trip(self, alg):
        e = encrypt("m2-explicit", "ftrun2-pw", ["algorithm=" + alg])
        assert ok(e), e.stderr
        d = decrypt(e.stdout.strip(), "ftrun2-pw", ["algorithm=" + alg])
        assert ok(d) and d.stdout.strip() == "m2-explicit", d.stderr

    def test_explicit_md5des_decrypts_with_default(self):
        e = encrypt("m2-md5des", "ftrun2-pw",
                    ["algorithm=PBEWithMD5AndDES", "keyObtentionIterations=1000"])
        assert ok(e), e.stderr
        d = decrypt(e.stdout.strip(), "ftrun2-pw")
        assert ok(d) and d.stdout.strip() == "m2-md5des", d.stderr

    def test_explicit_iterations_round_trip(self):
        e = encrypt("m2-iter", "ftrun2-pw", [ZERO_SALT, "keyObtentionIterations=4321"])
        d1000 = encrypt("m2-iter", "ftrun2-pw", [ZERO_SALT])
        assert ok(e) and ok(d1000)
        assert e.stdout.strip() != d1000.stdout.strip()
        d = decrypt(e.stdout.strip(), "ftrun2-pw", [ZERO_SALT, "keyObtentionIterations=4321"])
        assert ok(d) and d.stdout.strip() == "m2-iter", d.stderr

    def test_hex_output_round_trip(self):
        e = encrypt("m2-hex", "ftrun2-pw", ["stringOutputType=hexadecimal"])
        assert ok(e), e.stderr
        assert all(c in "0123456789ABCDEF" for c in e.stdout.strip())
        d = decrypt(e.stdout.strip(), "ftrun2-pw", ["stringOutputType=hexadecimal"])
        assert ok(d) and d.stdout.strip() == "m2-hex", d.stderr

    def test_unknown_algorithm_fails(self):
        e = encrypt("x", "ftrun2-pw", ["algorithm=FTRUN2-NO-SUCH-ALG"])
        assert e.stdout.strip() == ""
        assert "FTRUN2-NO-SUCH-ALG SecretKeyFactory not available" in e.stderr

    def test_missing_password_argument(self):
        from m2cli import ENCRYPT, run_cli
        r = run_cli(ENCRYPT, ["input=x"])
        assert r.returncode == 1
        assert "password" in (r.stdout + r.stderr).lower()


class TestAes256Iv:

    def test_pbe_aes256_random_iv_round_trip(self):
        e = encrypt("m2-aes", "ftrun2-pw", ["algorithm=" + AES, RANDOM_IV])
        assert ok(e), e.stderr
        raw = base64.b64decode(e.stdout.strip())
        # 16-byte salt (AES block size) + 16-byte IV + one 16-byte block
        assert len(raw) == 48, len(raw)
        d = decrypt(e.stdout.strip(), "ftrun2-pw", ["algorithm=" + AES, RANDOM_IV])
        assert ok(d) and d.stdout.strip() == "m2-aes", d.stderr

    def test_golden_aes256_ciphertext_decrypts(self):
        g = golden_aes()
        d = decrypt(g["ciphertext"], g["password"], ["algorithm=" + AES, RANDOM_IV])
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_aes256_unknown_iv_generator_class(self):
        e = encrypt("x", "ftrun2-pw", ["algorithm=" + AES, "ivGeneratorClassName=ftrun2.NoSuchIv"])
        assert e.stdout.strip() == ""
        assert "ERROR:" in e.stderr
