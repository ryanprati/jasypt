"""PBE legacy fallback across an IV-layout rotation (milestone 4 fix): legacy
entries accept algorithm[:iterations[:ivGenerator]] with ivGenerator none|random.

Rotation: pbe.default -> PBEWithHMACSHA512AndAES_256 + ivGenerator=random,
legacy=PBEWithMD5AndDES::none. Ciphertexts written by the DEFAULT CLI before the
rotation (PBEWithMD5AndDES, no IV) must still decrypt through the CLI after it;
new ciphertexts are AES-256 with a random IV.
"""
import base64

import pytest

from m4cli import (AES, DES, DIGEST, PBE_DEFAULT, RANDOM_IV, ROTATION, decrypt, digest_cli,
                   encrypt, golden_des, ok, read_log)

PW = "ftrun4-rot-pw"
ROT_NONE = dict(ROTATION, **{PBE_DEFAULT + "legacy": DES + "::none"})
ROT_NO_IV_COMPONENT = dict(ROTATION, **{PBE_DEFAULT + "legacy": DES})


class TestRotationEndToEnd:

    def test_pre_rotation_ciphertexts_decrypt_after_rotation(self):
        """Several ciphertexts written by the default CLI before the rotation all
        decrypt after it (sysprop configuration)."""
        olds = []
        for i in range(6):
            e = encrypt("ftrun4-old-%d" % i, PW)
            assert ok(e), e.stderr
            olds.append(e.stdout.strip())
        for i, c in enumerate(olds):
            d = decrypt(c, PW, sysprops=ROT_NONE)
            assert ok(d) and d.stdout.strip() == "ftrun4-old-%d" % i, (c, d.stderr)

    def test_baseline_golden_des_ciphertext_after_rotation(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops=ROT_NONE)
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_rotation_via_environment_variables(self):
        e = encrypt("ftrun4-env-old", PW)
        assert ok(e), e.stderr
        env = {"JASYPT_CRYPTO_PBE_DEFAULT_ALGORITHM": AES,
               "JASYPT_CRYPTO_PBE_DEFAULT_IV_GENERATOR": "random",
               "JASYPT_CRYPTO_PBE_DEFAULT_LEGACY": DES + "::none"}
        d = decrypt(e.stdout.strip(), PW, env_extra=env)
        assert ok(d) and d.stdout.strip() == "ftrun4-env-old", d.stderr

    def test_new_ciphertexts_are_aes256_random_iv(self, ft4, log_path):
        """After the rotation, encrypt uses only the primary (AES-256, random IV):
        output = salt(16)||iv(16)||cipher, decryptable with an explicit AES-256 +
        RandomIvGenerator CLI configuration, and NOT with the old default."""
        props = dict(ROT_NONE, **{"jasypt.crypto.provider": "ftrun4.FtRecordingProvider",
                                  "ftrun4.log": log_path})
        e = encrypt("ftrun4-new", PW, sysprops=props, classpath=ft4["cp"])
        assert ok(e), e.stderr
        kf = [l for l in read_log(log_path) if "getSecretKeyFactory" in l]
        assert kf == ["GLOBAL getSecretKeyFactory " + AES], read_log(log_path)
        raw = base64.b64decode(e.stdout.strip())
        assert len(raw) == 16 + 16 + 16, len(raw)
        d = decrypt(e.stdout.strip(), PW, ["algorithm=" + AES, RANDOM_IV])
        assert ok(d) and d.stdout.strip() == "ftrun4-new", d.stderr
        old_default = decrypt(e.stdout.strip(), PW)
        assert old_default.stdout.strip() != "ftrun4-new"
        rot = decrypt(e.stdout.strip(), PW, sysprops=ROT_NONE)
        assert ok(rot) and rot.stdout.strip() == "ftrun4-new", rot.stderr

    def test_primary_tried_first_then_legacy(self, ft4, log_path):
        e = encrypt("ftrun4-order", PW)
        assert ok(e), e.stderr
        props = dict(ROT_NONE, **{"jasypt.crypto.provider": "ftrun4.FtRecordingProvider",
                                  "ftrun4.log": log_path})
        d = decrypt(e.stdout.strip(), PW, sysprops=props, classpath=ft4["cp"])
        assert ok(d) and d.stdout.strip() == "ftrun4-order", d.stderr
        kf = [l.split(" ", 2)[2] for l in read_log(log_path) if "getSecretKeyFactory" in l]
        assert kf == [AES, DES], read_log(log_path)


class TestRotationControl:

    def test_without_iv_component_old_ciphertexts_not_reliably_recovered(self):
        """Control: legacy=PBEWithMD5AndDES (no ::none) inherits the profile's random
        IV generator, so the old no-IV DES layout is misread; the old plaintexts are
        not reliably recovered (at least one of several fails)."""
        recovered = 0
        total = 6
        outs = []
        for i in range(total):
            e = encrypt("ftrun4-ctl-%d" % i, PW)
            assert ok(e), e.stderr
            d = decrypt(e.stdout.strip(), PW, sysprops=ROT_NO_IV_COMPONENT)
            outs.append((d.stdout.strip(), d.stderr.strip()))
            if d.stdout.strip() == "ftrun4-ctl-%d" % i:
                recovered += 1
        assert recovered < total, outs

    def test_without_iv_component_golden_fails(self):
        """The baseline golden DES ciphertext is not recovered: depending on the
        bytes it is either rejected (ERROR) or, since the first 8 bytes of the
        no-IV layout are misread as part of an IV, decrypted to a corrupted
        plaintext - never the original."""
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops=ROT_NO_IV_COMPONENT)
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR:" in d.stderr or d.stdout.strip() != ""

    def test_without_legacy_old_ciphertext_fails(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops=ROTATION)
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr


class TestLegacyEntryForms:

    def test_iterations_and_iv_component(self):
        """algorithm:iterations:ivGenerator - an old DES ciphertext written with 5000
        iterations is read through PBEWithMD5AndDES:5000:none."""
        e = encrypt("ftrun4-5000", PW, ["keyObtentionIterations=5000"])
        assert ok(e), e.stderr
        wrong_iter = decrypt(e.stdout.strip(), PW, sysprops=ROT_NONE)
        assert wrong_iter.stdout.strip() != "ftrun4-5000"
        d = decrypt(e.stdout.strip(), PW,
                    sysprops=dict(ROTATION, **{PBE_DEFAULT + "legacy": DES + ":5000:none"}))
        assert ok(d) and d.stdout.strip() == "ftrun4-5000", d.stderr

    def test_legacy_random_iv_entry(self):
        """A legacy entry with ::random reads an old AES-256/random-IV ciphertext
        after a rotation of pbe.default to TripleDES/no IV."""
        e = encrypt("ftrun4-aes-old", PW, ["algorithm=" + AES, RANDOM_IV])
        assert ok(e), e.stderr
        props = {PBE_DEFAULT + "algorithm": "PBEWithMD5AndTripleDES",
                 PBE_DEFAULT + "legacy": AES + "::random"}
        d = decrypt(e.stdout.strip(), PW, sysprops=props)
        assert ok(d) and d.stdout.strip() == "ftrun4-aes-old", d.stderr

    def test_multiple_entries_mixed(self):
        g = golden_des()
        props = dict(ROTATION, **{PBE_DEFAULT + "legacy":
                                  "PBEWithMD5AndTripleDES::none," + DES + ":1000:none"})
        d = decrypt(g["ciphertext"], g["password"], sysprops=props)
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr


MALFORMED = [
    ("PBEWithMD5AndDES:abc", "non-numeric iteration count"),
    ("PBEWithMD5AndDES::bogus", "invalid IV generator"),
    ("PBEWithMD5AndDES:1000:none:x", "too many components"),
    (":1000", "empty algorithm"),
    ("PBEWithMD5AndDES:0", "iteration count lower than 1"),
]


class TestMalformedLegacy:

    @pytest.mark.parametrize("value,reason", MALFORMED)
    def test_malformed_legacy_fails_cleanly(self, value, reason):
        """Malformed legacy values fail with a clear configuration error (no stack
        trace, no decrypted output) naming the key, profile and entry."""
        g = golden_des()
        props = dict(ROTATION, **{PBE_DEFAULT + "legacy": value})
        d = decrypt(g["ciphertext"], g["password"], sysprops=props)
        assert d.stdout.strip() == ""
        err = d.stderr.strip()
        assert err.startswith("ERROR: Invalid value \"%s\" for key \"legacy\"" % value), err
        assert "pbe.default" in err and reason in err, err
        assert "\tat " not in d.stderr and "Exception" not in d.stderr, d.stderr

    def test_malformed_legacy_also_fails_encrypt(self):
        e = encrypt("x", PW, sysprops=dict(ROTATION, **{PBE_DEFAULT + "legacy": DES + "::bogus"}))
        assert e.stdout.strip() == ""
        assert "ERROR: Invalid value" in e.stderr and "invalid IV generator" in e.stderr, e.stderr


class TestDigestProfilesRejectIvComponent:

    def test_digest_default_legacy_with_iv_rejected(self):
        r = digest_cli("x", sysprops={"jasypt.crypto.digest.default.legacy": "MD5::none"})
        assert r.stdout.strip() == ""
        assert "has an IV generator component" in r.stderr, r.stderr
        assert "digest.default" in r.stderr

    def test_digest_default_legacy_without_iv_accepted(self):
        r = digest_cli("x", sysprops={"jasypt.crypto.digest.default.legacy": "SHA-1:5"})
        assert ok(r), r.stderr

    def test_password_basic_legacy_with_iv_rejected(self, security_cp):
        """password.basic (the Spring Security PasswordEncoder fallback profile) also
        rejects an IV component: EncryptionInitializationException."""
        from m4cli import SECURITY_HARNESS, run_java
        r = run_java(SECURITY_HARNESS,
                     ["digest-encode", "org.jasypt.springsecurity3.authentication.encoding.PasswordEncoder",
                      "pw"],
                     sysprops={"jasypt.crypto.password.basic.legacy": "MD5:1000:random"},
                     classpath=security_cp("jasypt-springsecurity3"))
        assert r.returncode == 3, r.stdout
        assert "EncryptionInitializationException" in r.stderr, r.stderr
        assert "has an IV generator component" in r.stderr, r.stderr
