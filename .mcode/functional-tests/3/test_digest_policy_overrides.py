"""digest.default / password.* profile overrides observed through the digest CLI
and the harness: system property > environment variable > jasypt-crypto.properties
(-Djasypt.crypto.config) > built-in; explicit CLI arguments / setters win."""
import base64
import binascii

from m3cli import (ZERO_SALT, b64t, digest_cli, harness, ok, oracle, verify_salted_b64)

SP = "jasypt.crypto.digest.default."
ENV = "JASYPT_CRYPTO_DIGEST_DEFAULT_"


def zero(alg, msg, iterations=1000, salt=8):
    return base64.b64encode(oracle(alg, msg, b"\0" * salt, iterations)).decode()


class TestSystemProperty:

    def test_sysprop_algorithm_sha256(self):
        r = digest_cli("ov", [ZERO_SALT], sysprops={SP + "algorithm": "SHA-256"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("SHA-256", "ov")

    def test_sysprop_iterations(self):
        r = digest_cli("ov", [ZERO_SALT], sysprops={SP + "iterations": "7"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("MD5", "ov", 7)

    def test_sysprop_salt_size(self):
        r = digest_cli("ov", sysprops={SP + "saltSizeBytes": "16"})
        assert ok(r), r.stderr
        raw = base64.b64decode(r.stdout.strip())
        assert len(raw) == 16 + 16
        assert verify_salted_b64(r.stdout.strip(), "MD5", "ov", 16, 1000)

    def test_sysprop_output_type_hex(self):
        r = digest_cli("ov", [ZERO_SALT], sysprops={SP + "outputType": "hexadecimal"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == binascii.hexlify(oracle("MD5", "ov", b"\0" * 8)).decode().upper()

    def test_cli_args_beat_sysprop(self):
        r = digest_cli("ov", [ZERO_SALT, "algorithm=MD5", "iterations=1000", "stringOutputType=base64"],
                       sysprops={SP + "algorithm": "SHA-512", SP + "iterations": "3",
                                 SP + "outputType": "hexadecimal"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("MD5", "ov")

    def test_sysprop_invalid_iterations_rejected(self):
        r = digest_cli("ov", sysprops={SP + "iterations": "abc"})
        assert r.stdout.strip() == ""
        assert ('Invalid value "abc" for key "iterations" of crypto policy profile "digest.default"'
                in r.stderr), r.stderr

    def test_sysprop_invalid_output_type_rejected(self):
        r = digest_cli("ov", sysprops={SP + "outputType": "base32"})
        assert r.stdout.strip() == ""
        assert 'Invalid value "base32" for key "outputType"' in r.stderr, r.stderr

    def test_sysprop_unknown_algorithm_fails(self):
        r = digest_cli("ov", sysprops={SP + "algorithm": "FTRUN-NOPE"})
        assert r.stdout.strip() == ""
        assert "FTRUN-NOPE MessageDigest not available" in r.stderr


class TestEnvironment:

    def test_env_algorithm_sha1(self):
        r = digest_cli("ov", [ZERO_SALT], env_extra={ENV + "ALGORITHM": "SHA-1"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("SHA-1", "ov")

    def test_env_salt_size_and_iterations(self):
        r = digest_cli("ov", env_extra={ENV + "SALT_SIZE_BYTES": "4", ENV + "ITERATIONS": "2"})
        assert ok(r), r.stderr
        assert len(base64.b64decode(r.stdout.strip())) == 4 + 16
        assert verify_salted_b64(r.stdout.strip(), "MD5", "ov", 4, 2)

    def test_sysprop_beats_env(self):
        r = digest_cli("ov", [ZERO_SALT], sysprops={SP + "algorithm": "SHA-256"},
                       env_extra={ENV + "ALGORITHM": "SHA-1"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("SHA-256", "ov")

    def test_cli_arg_beats_env(self):
        r = digest_cli("ov", [ZERO_SALT, "algorithm=SHA-384"], env_extra={ENV + "ALGORITHM": "SHA-1"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("SHA-384", "ov")


class TestConfigFile:

    def _cfg(self, tmp_path, body):
        p = tmp_path / "ftrun3-jasypt-crypto.properties"
        p.write_text(body)
        return str(p)

    def test_config_file_algorithm_sha512(self, tmp_path):
        cfg = self._cfg(tmp_path, SP + "algorithm=SHA-512\n")
        r = digest_cli("ov", [ZERO_SALT], sysprops={"jasypt.crypto.config": cfg})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("SHA-512", "ov")

    def test_env_beats_config_file(self, tmp_path):
        cfg = self._cfg(tmp_path, SP + "algorithm=SHA-512\n" + SP + "iterations=9\n")
        r = digest_cli("ov", [ZERO_SALT], sysprops={"jasypt.crypto.config": cfg},
                       env_extra={ENV + "ALGORITHM": "SHA-1"})
        assert ok(r), r.stderr
        # algorithm from env, iterations still from the file
        assert r.stdout.strip() == zero("SHA-1", "ov", 9)

    def test_cli_arg_beats_config_file(self, tmp_path):
        cfg = self._cfg(tmp_path, SP + "algorithm=SHA-512\n" + SP + "iterations=9\n")
        r = digest_cli("ov", [ZERO_SALT, "algorithm=MD5", "iterations=1000"],
                       sysprops={"jasypt.crypto.config": cfg})
        assert ok(r), r.stderr
        assert r.stdout.strip() == zero("MD5", "ov")

    def test_missing_config_file_fails_clearly(self, tmp_path):
        missing = str(tmp_path / "ftrun3-does-not-exist.properties")
        r = digest_cli("ov", sysprops={"jasypt.crypto.config": missing})
        assert r.stdout.strip() == ""
        assert "Cannot read jasypt crypto configuration file" in r.stderr, r.stderr


class TestPasswordProfiles:
    """password.basic / password.strong / password.configurable / digest.plain
    profile overrides reach the util classes (harness)."""

    def test_password_basic_sysprop_sha256(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Basic", b64t("pw"),
                    sysprops={"jasypt.crypto.password.basic.algorithm": "SHA-256"})
        assert ok(r), r.stderr
        assert len(base64.b64decode(r.stdout.strip())) == 8 + 32
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "pw", 8, 1000)

    def test_password_basic_default_unchanged(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Basic", b64t("pw"))
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "pw", 8, 1000)

    def test_password_strong_default_sha256_100000_salt16(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Strong", b64t("pw"))
        assert ok(r), r.stderr
        assert len(base64.b64decode(r.stdout.strip())) == 16 + 32
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "pw", 16, 100000)

    def test_password_strong_env_iterations(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Strong", b64t("pw"),
                    env_extra={"JASYPT_CRYPTO_PASSWORD_STRONG_ITERATIONS": "10"})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "pw", 16, 10)

    def test_password_configurable_profile_and_explicit_setter(self, ft3):
        prof = {"jasypt.crypto.password.configurable.algorithm": "SHA-512"}
        r = harness(ft3["cp"], "pw-encrypt", "Configurable", b64t("pw"), sysprops=prof)
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "SHA-512", "pw", 8, 1000)
        r2 = harness(ft3["cp"], "pw-encrypt", "Configurable:SHA-1", b64t("pw"), sysprops=prof)
        assert ok(r2), r2.stderr
        assert verify_salted_b64(r2.stdout.strip(), "SHA-1", "pw", 8, 1000)   # setter wins

    def test_configurable_plain_digest_toggle_not_overridden(self, ft3):
        prof = {"jasypt.crypto.password.configurable.iterations": "50",
                "jasypt.crypto.password.configurable.saltSizeBytes": "16"}
        r = harness(ft3["cp"], "pw-encrypt", "Configurable:plainDigest", b64t("jasypt"), sysprops=prof)
        assert ok(r), r.stderr
        # plainDigest=true still means 1 iteration, no salt: plain MD5
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", "jasypt", b"", 1)).decode()

    def test_configurable_plain_digest_false_then_sysprop_before_first_use(self, ft3):
        # setPlainDigest(false) records nothing: profile values set after the
        # setter but before the first encryptPassword are picked up.
        r = harness(ft3["cp"], "pw-deferred", "Configurable:plainDigestOff", b64t("pw"),
                    "jasypt.crypto.password.configurable.iterations=7",
                    "jasypt.crypto.password.configurable.saltSizeBytes=12")
        assert ok(r), r.stderr
        assert len(base64.b64decode(r.stdout.strip())) == 12 + 16
        assert verify_salted_b64(r.stdout.strip(), "MD5", "pw", 12, 7)

    def test_configurable_plain_digest_true_then_sysprop_before_first_use(self, ft3):
        # setPlainDigest(true) is applied at first use and beats late profile overrides.
        r = harness(ft3["cp"], "pw-deferred", "Configurable:plainDigest", b64t("jasypt"),
                    "jasypt.crypto.password.configurable.iterations=7",
                    "jasypt.crypto.password.configurable.saltSizeBytes=12")
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", "jasypt", b"", 1)).decode()

    def test_configurable_plain_digest_false_digester_config_beats_profile(self, ft3):
        # setPlainDigest(false) no longer snapshots profile values that outrank a DigesterConfig.
        r = harness(ft3["cp"], "pw-encrypt", "Configurable:configIter=5:plainDigestOff", b64t("pw"),
                    sysprops={"jasypt.crypto.password.configurable.iterations": "50"})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "pw", 8, 5)

    def test_configurable_plain_digest_true_beats_digester_config(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Configurable:configIter=5:plainDigest", b64t("jasypt"))
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", "jasypt", b"", 1)).decode()

    def test_configurable_set_plain_digest_after_use_rejected(self, ft3):
        r = harness(ft3["cp"], "pw-toggle-after-use", "true", b64t("pw"))
        assert r.returncode == 3, r.stdout
        assert "AlreadyInitializedException" in r.stderr, r.stderr

    def test_digest_plain_profile_util_digester(self, ft3):
        r = harness(ft3["cp"], "plain-digest", "default", b64t("abc"),
                    sysprops={"jasypt.crypto.digest.plain.algorithm": "SHA-256"})
        assert ok(r), r.stderr
        assert base64.b64decode(r.stdout.strip()) == oracle("SHA-256", b"abc", b"", 1)

    def test_util_digester_explicit_algorithm_beats_profile(self, ft3):
        r = harness(ft3["cp"], "plain-digest", "SHA-1", b64t("abc"),
                    sysprops={"jasypt.crypto.digest.plain.algorithm": "SHA-256"})
        assert ok(r), r.stderr
        assert base64.b64decode(r.stdout.strip()) == oracle("SHA-1", b"abc", b"", 1)

    def test_select_profile_on_digester(self, ft3):
        r = harness(ft3["cp"], "profile-digest", "password.strong", b64t("pw"),
                    sysprops={"jasypt.crypto.password.strong.iterations": "3"})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "pw", 16, 3)

    def test_unknown_profile_rejected(self, ft3):
        r = harness(ft3["cp"], "profile-digest", "pbe.default", b64t("pw"))
        assert r.returncode == 3
        assert "Profile is not a digest or password profile: pbe.default" in r.stderr, r.stderr
