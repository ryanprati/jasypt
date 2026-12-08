"""JasyptStringDigestCLI default behaviour after the digest path moved onto the
CryptoProvider SPI / digest.default profile: MD5, 1000 iterations, 8-byte
random salt prepended, Base64 output -- verified with an independent
python hashlib oracle (no jasypt code involved)."""
import base64
import binascii

from m3cli import (ZERO_SALT, digest_cli, ok, oracle, verify_salted_b64)


class TestDigestCliDefaults:

    def test_default_digest_md5_1000_salt8_base64(self):
        r = digest_cli("ftrun3-default")
        assert ok(r), r.stderr
        out = r.stdout.strip()
        raw = base64.b64decode(out, validate=True)
        assert len(raw) == 8 + 16, out                      # 8-byte salt + MD5
        assert verify_salted_b64(out, "MD5", "ftrun3-default", 8, 1000)

    def test_default_digest_salt_is_random(self):
        a = digest_cli("ftrun3-random").stdout.strip()
        b = digest_cli("ftrun3-random").stdout.strip()
        assert a and b and a != b
        assert verify_salted_b64(a, "MD5", "ftrun3-random") and verify_salted_b64(b, "MD5", "ftrun3-random")

    def test_zero_salt_digest_equals_oracle(self):
        # ZeroSaltGenerator does not include the salt: output = MD5^1000(0x00*8 || msg)
        r = digest_cli("hello", [ZERO_SALT])
        assert ok(r), r.stderr
        expected = base64.b64encode(oracle("MD5", "hello", b"\0" * 8, 1000)).decode()
        assert r.stdout.strip() == expected == "tZwC7l0zvwqG/FmREpwkig=="

    def test_explicit_args_sha256_hex_iterations(self):
        r = digest_cli("ftrun3-args", ["algorithm=SHA-256", "iterations=5", "saltSizeBytes=16",
                                       "stringOutputType=hexadecimal"])
        assert ok(r), r.stderr
        raw = binascii.unhexlify(r.stdout.strip())
        assert len(raw) == 16 + 32
        assert raw[16:] == oracle("SHA-256", "ftrun3-args", raw[:16], 5)

    def test_unicode_input_nfc_normalized(self):
        # e + combining acute (NFD) must digest exactly like the NFC form
        r = digest_cli("été", [ZERO_SALT])
        assert ok(r), r.stderr
        expected = base64.b64encode(oracle("MD5", "été", b"\0" * 8, 1000)).decode()
        assert r.stdout.strip() == expected

    def test_long_input_boundary(self):
        msg = "x" * 5000
        r = digest_cli(msg, [ZERO_SALT, "iterations=1"])
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", msg, b"\0" * 8, 1)).decode()

    def test_unknown_algorithm_reports_error(self):
        r = digest_cli("x", ["algorithm=FTRUN-NOPE"])
        assert r.stdout.strip() == ""
        assert "ERROR" in r.stderr and "FTRUN-NOPE MessageDigest not available" in r.stderr

    def test_missing_input_shows_usage(self):
        from m3cli import DIGEST, run_java
        r = run_java(DIGEST, ["verbose=false", "algorithm=MD5"])
        assert r.returncode == 1
        usage = r.stdout + r.stderr
        assert "USAGE: org.jasypt.intf.cli.JasyptStringDigestCLI" in usage and "input" in usage

    def test_invalid_iterations_reports_error(self):
        r = digest_cli("x", ["iterations=0"])
        assert r.stdout.strip() == ""
        assert "ERROR" in r.stderr
