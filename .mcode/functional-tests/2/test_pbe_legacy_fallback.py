"""pbe.default 'legacy' list (comma-separated algorithm[:iterations]) observed
through the PBE CLIs: decrypt tries the primary config first and only on
failure each legacy entry in order; encrypt always uses the primary config.

The old-ciphertext inputs are FIXED (golden vector written by the unmodified
code, or ZeroSaltGenerator output), so whether the primary TripleDES attempt
fails is identical on every run (no 1/256 padding flakiness).
"""
import os

from m2cli import (ENV_PREFIX, PROP_PREFIX, ZERO_SALT, decrypt, encrypt, golden_des, ok, read_log)

PW = "ftrun2-pw"
TDES = "PBEWithMD5AndTripleDES"
DES = "PBEWithMD5AndDES"
ROTATION = {PROP_PREFIX + "algorithm": TDES, PROP_PREFIX + "legacy": DES}


class TestLegacyRotationSysProp:

    def test_rotation_decrypts_old_des_golden_ciphertext(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops=ROTATION)
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_without_legacy_old_ciphertext_fails(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops={PROP_PREFIX + "algorithm": TDES})
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr

    def test_empty_legacy_same_failure(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"],
                    sysprops={PROP_PREFIX + "algorithm": TDES, PROP_PREFIX + "legacy": ""})
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR:" in d.stderr

    def test_rotation_new_encryption_uses_tripledes(self, ft2_build, tmp_path):
        """Encrypt always uses the primary: under the rotation config the SPI only
        sees PBEWithMD5AndTripleDES requests (recording provider log), and the result
        decrypts with an explicit TripleDES algorithm."""
        log = str(tmp_path / "rot-enc.log")
        props = dict(ROTATION)
        props.update({"jasypt.crypto.provider": "ftrun2.FtPbeRecordingProvider", "ftrun2.log": log})
        r = encrypt("m2-rot", PW, sysprops=props, classpath=ft2_build["cp"])
        assert ok(r), r.stderr
        kf = [l for l in read_log(log) if l.startswith("getSecretKeyFactory")]
        assert kf == ["getSecretKeyFactory PBEWithMD5AndTripleDES default"], kf
        d = decrypt(r.stdout.strip(), PW, ["algorithm=" + TDES])
        assert ok(d) and d.stdout.strip() == "m2-rot", d.stderr

    def test_rotation_round_trip_and_tripledes_readable(self):
        e = encrypt("m2-rot-rt", PW, sysprops=ROTATION)
        assert ok(e), e.stderr
        d = decrypt(e.stdout.strip(), PW, sysprops=ROTATION)
        assert ok(d) and d.stdout.strip() == "m2-rot-rt", d.stderr
        d2 = decrypt(e.stdout.strip(), PW, ["algorithm=" + TDES])
        assert ok(d2) and d2.stdout.strip() == "m2-rot-rt", d2.stderr

    def test_rotation_fixed_salt_des_ciphertext(self):
        """Fixed-salt path (salt not stored in the ciphertext): a DES/zero-salt
        ciphertext is read through the legacy entry with the same salt generator."""
        old = encrypt("m2-fixed", PW, [ZERO_SALT])
        assert ok(old), old.stderr
        plain_tdes = decrypt(old.stdout.strip(), PW, [ZERO_SALT, "algorithm=" + TDES])
        assert plain_tdes.stdout.strip() != "m2-fixed"
        d = decrypt(old.stdout.strip(), PW, [ZERO_SALT], sysprops=ROTATION)
        assert ok(d) and d.stdout.strip() == "m2-fixed", d.stderr

    def test_legacy_with_iterations(self):
        old = encrypt("m2-legacy-iter", PW, [ZERO_SALT, "algorithm=" + DES,
                                              "keyObtentionIterations=5000"])
        assert ok(old), old.stderr
        no_iter = decrypt(old.stdout.strip(), PW, [ZERO_SALT], sysprops=ROTATION)
        assert no_iter.stdout.strip() != "m2-legacy-iter"
        d = decrypt(old.stdout.strip(), PW, [ZERO_SALT],
                    sysprops={PROP_PREFIX + "algorithm": TDES, PROP_PREFIX + "legacy": DES + ":5000"})
        assert ok(d) and d.stdout.strip() == "m2-legacy-iter", d.stderr

    def test_multiple_legacy_entries(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"],
                    sysprops={PROP_PREFIX + "algorithm": TDES,
                              PROP_PREFIX + "legacy": "PBEWithSHA1AndDESede:2000, " + DES + ":1000"})
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_legacy_wrong_password_still_fails(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["wrong_password"], sysprops=ROTATION)
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr

    def test_explicit_cli_algorithm_with_legacy(self):
        """Explicit CLI algorithm replaces only the primary; legacy still applies."""
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], ["algorithm=PBEWithSHA1AndDESede"],
                    sysprops={PROP_PREFIX + "legacy": DES})
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_malformed_legacy_rejected(self):
        d = decrypt("AAAAAAAAAAAAAAAAAAAAAA==", PW, sysprops={PROP_PREFIX + "legacy": DES + ":x"})
        assert d.stdout.strip() == ""
        assert ('ERROR: Invalid value "PBEWithMD5AndDES:x" for key "legacy" of crypto policy '
                'profile "pbe.default" (from system property "jasypt.crypto.pbe.default.legacy"): '
                'Legacy entry "PBEWithMD5AndDES:x" has a non-numeric iteration count') in d.stderr


class TestLegacyOtherSources:

    def test_legacy_via_env(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"],
                    env_extra={ENV_PREFIX + "ALGORITHM": TDES, ENV_PREFIX + "LEGACY": DES})
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr

    def test_legacy_via_config_file(self, tmp_path):
        p = tmp_path / "ftrun2-legacy.properties"
        # PBEWithSHA1AndDESede as primary so the zero-salt encryption check works
        # (SunJCE rejects an all-zero salt for PBEWithMD5AndTripleDES, also in the original code)
        p.write_text("%salgorithm=%s\n%slegacy=%s\n" % (PROP_PREFIX, "PBEWithSHA1AndDESede", PROP_PREFIX, DES))
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops={"jasypt.crypto.config": str(p)})
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr
        e = encrypt("m2-cfg", PW, [ZERO_SALT], sysprops={"jasypt.crypto.config": str(p)})
        ref = encrypt("m2-cfg", PW, [ZERO_SALT, "algorithm=PBEWithSHA1AndDESede"])
        assert ok(e) and e.stdout.strip() == ref.stdout.strip()
