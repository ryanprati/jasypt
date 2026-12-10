"""CryptoPolicy overrides of random.salt / random.iv reach RandomSaltGenerator /
RandomIvGenerator through the CLI.

Precedence: sysprop jasypt.crypto.<profile>.<key> > env JASYPT_CRYPTO_<PROFILE>_<KEY>
> jasypt-crypto.properties (classpath or -Djasypt.crypto.config) > built-in default.

A recording CryptoProvider (ftrun.FtRecordingCryptoProvider, selected with
-Djasypt.crypto.provider) logs every getSecureRandom(<algorithm>) call so the
algorithm that actually reached the SPI is observable.
"""
import os

from conftest import CORE_JAR, DECRYPT, DIGEST, ENCRYPT, run_cli

SALT_PROP = "jasypt.crypto.random.salt.secureRandomAlgorithm"
SALT_ENV = "JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM"
IV_PROP = "jasypt.crypto.random.iv.secureRandomAlgorithm"
IV_ENV = "JASYPT_CRYPTO_RANDOM_IV_SECURE_RANDOM_ALGORITHM"
REC = "ftrun.FtRecordingCryptoProvider"
AES_ARGS = ["algorithm=PBEWITHHMACSHA512ANDAES_256",
            "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator"]


def _cp(ft_build):
    return CORE_JAR + os.pathsep + ft_build["plain_jar"]


def _recorded(log):
    if not os.path.exists(log):
        return []
    with open(log) as f:
        return [l.strip() for l in f if "getSecureRandom" in l]


def _enc_dec(ft_build, tmp, sysprops=None, env=None, extra=None, plaintext="policy-ok"):
    log = str(tmp / "ftrun_sr.log")
    props = {"jasypt.crypto.provider": REC, "ftrun.log": log}
    props.update(sysprops or {})
    args = ["verbose=false", "password=ftrun-pw"] + (extra or [])
    enc = run_cli(ENCRYPT, args + ["input=" + plaintext], sysprops=props, env_extra=env,
                  classpath=_cp(ft_build))
    calls = _recorded(log)
    dec = run_cli(DECRYPT, args + ["input=" + enc.stdout.strip()], classpath=CORE_JAR)
    return enc, dec, calls


class TestSystemPropertyOverride:

    def test_default_policy_requests_sha1prng(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft)
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom SHA1PRNG"], calls
        assert dec.stdout.strip() == "policy-ok"

    def test_sysprop_nativeprng_salt(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, sysprops={SALT_PROP: "NativePRNG"})
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom NativePRNG"], calls
        assert dec.returncode == 0 and dec.stdout.strip() == "policy-ok", dec.stderr

    def test_sysprop_bogus_salt_algorithm_fails_init(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    sysprops={SALT_PROP: "FTRUN-BOGUS-PRNG"})
        assert r.stdout.strip() == ""
        assert "ERROR:" in r.stderr
        assert "NoSuchAlgorithmException: FTRUN-BOGUS-PRNG SecureRandom not available" in r.stderr

    def test_sysprop_empty_value_rejected(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"], sysprops={SALT_PROP: ""})
        assert r.stdout.strip() == ""
        assert ('Invalid value "" for key "secureRandomAlgorithm" of crypto policy profile '
                '"random.salt"') in r.stderr
        assert "value cannot be empty" in r.stderr

    def test_digest_cli_honours_salt_policy(self):
        r = run_cli(DIGEST, ["verbose=false", "input=x"], sysprops={SALT_PROP: "FTRUN-BOGUS-PRNG"})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-PRNG SecureRandom not available" in r.stderr
        ok = run_cli(DIGEST, ["verbose=false", "input=x"], sysprops={SALT_PROP: "NativePRNG"})
        assert ok.returncode == 0 and ok.stdout.strip() and ok.stderr.strip() == "", ok.stderr

    def test_sysprop_random_iv_override(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, sysprops={IV_PROP: "NativePRNG"}, extra=AES_ARGS)
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert sorted(calls) == ["RECORDING getSecureRandom NativePRNG",
                                 "RECORDING getSecureRandom SHA1PRNG"], calls
        assert dec.stdout.strip() == "policy-ok", dec.stderr

    def test_sysprop_bogus_random_iv_fails_init(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"] + AES_ARGS,
                    sysprops={IV_PROP: "FTRUN-BOGUS-IV"})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-IV SecureRandom not available" in r.stderr


class TestEnvironmentOverride:

    def test_env_nativeprng_salt(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, env={SALT_ENV: "NativePRNG"})
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom NativePRNG"], calls
        assert dec.stdout.strip() == "policy-ok"

    def test_env_bogus_salt_fails_init(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    env_extra={SALT_ENV: "FTRUN-BOGUS-ENV"})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-ENV SecureRandom not available" in r.stderr

    def test_env_random_iv_override(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, env={IV_ENV: "NativePRNG"}, extra=AES_ARGS)
        assert enc.returncode == 0, enc.stderr
        assert sorted(calls) == ["RECORDING getSecureRandom NativePRNG",
                                 "RECORDING getSecureRandom SHA1PRNG"], calls
        assert dec.stdout.strip() == "policy-ok"

    def test_sysprop_beats_env(self, ft_build, tmp_ft):
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, sysprops={SALT_PROP: "NativePRNG"},
                                   env={SALT_ENV: "FTRUN-BOGUS-ENV"})
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom NativePRNG"], calls
        assert dec.stdout.strip() == "policy-ok"


class TestConfigFileOverride:

    def _cfg(self, tmp, value, key=SALT_PROP):
        p = tmp / "ftrun-jasypt-crypto.properties"
        p.write_text("# ftrun\n%s=%s\n" % (key, value))
        return str(p)

    def test_config_file_nativeprng(self, ft_build, tmp_ft):
        cfg = self._cfg(tmp_ft, "NativePRNG")
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, sysprops={"jasypt.crypto.config": cfg})
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom NativePRNG"], calls
        assert dec.stdout.strip() == "policy-ok"

    def test_config_file_bogus_fails_init(self, tmp_ft):
        cfg = self._cfg(tmp_ft, "FTRUN-BOGUS-FILE")
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    sysprops={"jasypt.crypto.config": cfg})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-FILE SecureRandom not available" in r.stderr

    def test_env_beats_config_file(self, ft_build, tmp_ft):
        cfg = self._cfg(tmp_ft, "FTRUN-BOGUS-FILE")
        enc, dec, calls = _enc_dec(ft_build, tmp_ft, sysprops={"jasypt.crypto.config": cfg},
                                   env={SALT_ENV: "NativePRNG"})
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert calls == ["RECORDING getSecureRandom NativePRNG"], calls
        assert dec.stdout.strip() == "policy-ok"

    def test_missing_config_file_fails_clearly(self, tmp_ft):
        missing = str(tmp_ft / "ftrun-does-not-exist.properties")
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    sysprops={"jasypt.crypto.config": missing})
        assert r.stdout.strip() == ""
        assert "Cannot read jasypt crypto configuration file" in r.stderr
        assert 'specified by system property "jasypt.crypto.config"' in r.stderr

    def test_classpath_config_resource(self, ft_build, tmp_ft):
        res_dir = tmp_ft / "ftrun_cpres"
        res_dir.mkdir()
        (res_dir / "jasypt-crypto.properties").write_text("%s=FTRUN-BOGUS-CP\n" % SALT_PROP)
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    classpath=CORE_JAR + os.pathsep + str(res_dir))
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-CP SecureRandom not available" in r.stderr
