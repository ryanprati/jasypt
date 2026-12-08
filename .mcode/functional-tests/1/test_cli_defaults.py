"""Default CLI behaviour must be unchanged after routing salt/IV/registry through the SPI."""
import base64
import binascii
import hashlib
import subprocess

from conftest import (CORE_JAR, DECRYPT, DIGEST, ENCRYPT, JAVA, LIST_ALGOS, run_cli)


def _verify_digest(b64_or_hex, message, algorithm, iterations, salt_size, hexa=False):
    raw = binascii.unhexlify(b64_or_hex) if hexa else base64.b64decode(b64_or_hex)
    salt, digest = raw[:salt_size], raw[salt_size:]
    h = hashlib.new(algorithm.replace("-", "").lower())
    h.update(salt + message.encode("utf-8"))
    d = h.digest()
    for _ in range(iterations - 1):
        d = hashlib.new(algorithm.replace("-", "").lower(), d).digest()
    return d == digest


class TestEncryptDecryptDefaults:

    def test_default_encrypt_decrypt_round_trip(self):
        enc = run_cli(ENCRYPT, ["verbose=false", "input=ftrun default plaintext", "password=ftrun-pw"])
        assert enc.returncode == 0, enc.stderr
        assert enc.stderr.strip() == ""
        ct = enc.stdout.strip()
        raw = base64.b64decode(ct)
        # PBEWithMD5AndDES default: 8-byte random salt + DES block(s)
        assert len(raw) >= 16 and (len(raw) - 8) % 8 == 0
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + ct, "password=ftrun-pw"])
        assert dec.returncode == 0, dec.stderr
        assert dec.stdout.strip() == "ftrun default plaintext"

    def test_default_encrypt_is_salted_random(self):
        a = run_cli(ENCRYPT, ["verbose=false", "input=same", "password=pw"]).stdout.strip()
        b = run_cli(ENCRYPT, ["verbose=false", "input=same", "password=pw"]).stdout.strip()
        assert a and b and a != b
        assert base64.b64decode(a)[:8] != base64.b64decode(b)[:8]

    def test_aes256_random_iv_round_trip(self):
        args = ["verbose=false", "password=ftrun-pw", "algorithm=PBEWITHHMACSHA512ANDAES_256",
                "saltGeneratorClassName=org.jasypt.salt.RandomSaltGenerator",
                "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator",
                "stringOutputType=hexadecimal"]
        enc = run_cli(ENCRYPT, args + ["input=aes payload"])
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        ct = enc.stdout.strip()
        raw = binascii.unhexlify(ct)
        # salt (block-size 16) + random IV (16) + one AES block for an 11-byte message
        assert len(raw) == 16 + 16 + 16
        dec = run_cli(DECRYPT, args + ["input=" + ct])
        assert dec.returncode == 0, dec.stderr
        assert dec.stdout.strip() == "aes payload"

    def test_decrypt_wrong_password_reports_error(self):
        ct = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=right"]).stdout.strip()
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + ct, "password=wrong"])
        # legacy CLI contract: error on stderr, exit 0. With PBEWithMD5AndDES/PKCS5 a
        # wrong key occasionally yields valid padding (~1/256), producing garbage
        # instead of an error; either way the plaintext must not be recovered.
        assert dec.returncode == 0
        assert dec.stdout.strip() != "x"
        if dec.stdout.strip() == "":
            assert "ERROR: Operation not possible (Bad input or parameters)" in dec.stderr

    def test_encrypt_missing_password_shows_usage(self):
        enc = run_cli(ENCRYPT, ["verbose=false", "input=x"])
        assert enc.returncode == 1
        assert "USAGE:" in enc.stderr and "password" in enc.stderr


class TestDigestDefaults:

    def test_default_digest_verifies(self):
        r = run_cli(DIGEST, ["verbose=false", "input=ftrun-digest"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        out = r.stdout.strip()
        assert len(base64.b64decode(out)) == 8 + 16  # 8-byte salt + MD5
        assert _verify_digest(out, "ftrun-digest", "MD5", 1000, 8)

    def test_sha256_hex_digest_verifies(self):
        r = run_cli(DIGEST, ["verbose=false", "input=ftrun-digest", "algorithm=SHA-256",
                             "iterations=5", "saltSizeBytes=16", "stringOutputType=hexadecimal"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        out = r.stdout.strip()
        assert len(out) == 2 * (16 + 32)
        assert _verify_digest(out, "ftrun-digest", "SHA-256", 5, 16, hexa=True)

    def test_digest_salts_are_random(self):
        a = run_cli(DIGEST, ["verbose=false", "input=x"]).stdout.strip()
        b = run_cli(DIGEST, ["verbose=false", "input=x"]).stdout.strip()
        assert a != b
        assert _verify_digest(a, "x", "MD5", 1000, 8) and _verify_digest(b, "x", "MD5", 1000, 8)


class TestListAlgorithms:

    def test_list_algorithms_unchanged(self, ft_build):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        oracle = subprocess.run([JAVA, "-cp", ft_build["classes"], "ftrun.FtLegacyAlgorithmList"],
                                capture_output=True, text=True, check=True)
        assert r.stdout == oracle.stdout
        assert "PBEWITHMD5ANDDES" in r.stdout and "SHA-256" in r.stdout
        assert "FTRUN" not in r.stdout
