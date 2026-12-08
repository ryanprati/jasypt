"""Gap tests for the milestone-1 code-review fixes, exercised through the CLI.

1. CryptoProviders.obtainSecureRandom (shared by RandomSaltGenerator / RandomIvGenerator):
   the random.salt / random.iv policy algorithm reaches the (default or custom) provider,
   and an unknown algorithm fails with no fallback, from every policy source.
2. SecurityException while reading a policy/provider source => that source is treated as
   unavailable (the next precedence level applies). Exercised with a real Java
   SecurityManager and a policy file that grants only selected permissions. The explicit
   -Djasypt.crypto.config file and an explicit jasypt.crypto.provider class must still
   fail loudly when invalid.
"""
import os

from conftest import CORE_JAR, DECRYPT, DIGEST, ENCRYPT, LIST_ALGOS, run_cli

SALT_PROP = "jasypt.crypto.random.salt.secureRandomAlgorithm"
SALT_ENV = "JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM"
IV_PROP = "jasypt.crypto.random.iv.secureRandomAlgorithm"
IV_ENV = "JASYPT_CRYPTO_RANDOM_IV_SECURE_RANDOM_ALGORITHM"
REC = "ftrun.FtRecordingCryptoProvider"
AES_ARGS = ["algorithm=PBEWITHHMACSHA512ANDAES_256",
            "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator"]

# Permissions the CLI + JCA need to run at all under a SecurityManager. Deliberately
# NOT granted: read of jasypt.crypto.* system properties, getenv.*, and file reads
# outside the given paths. Individual tests add exactly what they want visible.
_BASE_PERMS = [
    'permission java.util.PropertyPermission "file.encoding", "read";',
    'permission java.util.PropertyPermission "jdk.*", "read";',
    'permission java.util.PropertyPermission "sun.*", "read";',
    'permission java.util.PropertyPermission "java.*", "read";',
    'permission java.util.PropertyPermission "user.*", "read";',
    'permission java.util.PropertyPermission "os.*", "read";',
    'permission java.util.PropertyPermission "line.separator", "read";',
    'permission java.util.PropertyPermission "securerandom.*", "read";',
    'permission java.util.PropertyPermission "ftrun.log", "read";',
    'permission java.security.SecurityPermission "*";',
    'permission java.lang.RuntimePermission "getClassLoader";',
    'permission java.lang.RuntimePermission "getProtectionDomain";',
    'permission java.lang.RuntimePermission "accessClassInPackage.sun.*";',
    'permission java.io.FilePermission "/dev/random", "read";',
    'permission java.io.FilePermission "/dev/urandom", "read";',
    'permission java.io.FilePermission "${java.home}${/}-", "read";',
]


def _policy(tmp, extra_perms=(), readable_files=(), writable_files=()):
    perms = list(_BASE_PERMS) + list(extra_perms)
    for p in readable_files:
        perms.append('permission java.io.FilePermission "%s", "read";' % p)
    for p in writable_files:
        perms.append('permission java.io.FilePermission "%s", "read,write";' % p)
    path = tmp / "ftrun-sm.policy"
    path.write_text("grant {\n  " + "\n  ".join(perms) + "\n};\n")
    # single "=" appends to the JDK default policy (keeps AllPermission for jre/lib/ext)
    return {"java.security.manager": "default", "java.security.policy": str(path)}


def _cp(*jars):
    return os.pathsep.join((CORE_JAR,) + jars)


def _recorded(log):
    if not os.path.exists(log):
        return []
    with open(log) as f:
        return [l.strip() for l in f if "getSecureRandom" in l]


def _prop_read(name):
    return 'permission java.util.PropertyPermission "%s", "read";' % name


def _getenv(name):
    return 'permission java.lang.RuntimePermission "getenv.%s";' % name


class TestSharedSecureRandomWiring:
    """obtainSecureRandom: policy algorithm reaches the provider; no fallback on unknown."""

    def test_bogus_salt_with_custom_provider_no_fallback(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_nofb.log")
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    sysprops={"jasypt.crypto.provider": REC, "ftrun.log": log,
                              SALT_PROP: "FTRUN-BOGUS-NOFB"},
                    classpath=_cp(ft_build["plain_jar"]))
        assert r.stdout.strip() == ""
        assert "ERROR:" in r.stderr
        assert "FTRUN-BOGUS-NOFB SecureRandom not available" in r.stderr
        # Exactly one request, for the configured algorithm: no retry with another algorithm.
        assert _recorded(log) == ["RECORDING getSecureRandom FTRUN-BOGUS-NOFB"], _recorded(log)

    def test_env_bogus_random_iv_fails_init(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"] + AES_ARGS,
                    env_extra={IV_ENV: "FTRUN-BOGUS-IV-ENV"})
        assert r.stdout.strip() == ""
        assert "ERROR:" in r.stderr
        assert "FTRUN-BOGUS-IV-ENV SecureRandom not available" in r.stderr

    def test_config_file_bogus_random_iv_fails_init(self, tmp_ft):
        cfg = tmp_ft / "ftrun-iv.properties"
        cfg.write_text("%s=FTRUN-BOGUS-IV-FILE\n" % IV_PROP)
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"] + AES_ARGS,
                    sysprops={"jasypt.crypto.config": str(cfg)})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-IV-FILE SecureRandom not available" in r.stderr

    def test_config_file_random_iv_override_round_trip(self, ft_build, tmp_ft):
        cfg = tmp_ft / "ftrun-iv-ok.properties"
        cfg.write_text("%s=NativePRNG\n" % IV_PROP)
        log = str(tmp_ft / "ftrun_ivcfg.log")
        enc = run_cli(ENCRYPT, ["verbose=false", "input=iv-cfg", "password=pw"] + AES_ARGS,
                      sysprops={"jasypt.crypto.provider": REC, "ftrun.log": log,
                                "jasypt.crypto.config": str(cfg)},
                      classpath=_cp(ft_build["plain_jar"]))
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert sorted(_recorded(log)) == ["RECORDING getSecureRandom NativePRNG",
                                          "RECORDING getSecureRandom SHA1PRNG"], _recorded(log)
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + enc.stdout.strip(), "password=pw"]
                      + AES_ARGS)
        assert dec.returncode == 0 and dec.stdout.strip() == "iv-cfg", dec.stderr

    def test_digest_env_bogus_salt_fails(self):
        r = run_cli(DIGEST, ["verbose=false", "input=x"], env_extra={SALT_ENV: "FTRUN-BOGUS-DIG"})
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-DIG SecureRandom not available" in r.stderr


class TestSecurityManagerDeniedSources:
    """A source whose read is denied by the SecurityManager is skipped, not fatal."""

    def test_sm_denied_sysprop_falls_back_to_env(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_sm1.log")
        sp = _policy(tmp_ft, extra_perms=[_prop_read("jasypt.crypto.provider"), _getenv(SALT_ENV)],
                     readable_files=[ft_build["plain_jar"]], writable_files=[log])
        sp.update({"jasypt.crypto.provider": REC, "ftrun.log": log, SALT_PROP: "FTRUN-BOGUS-DENIED"})
        enc = run_cli(ENCRYPT, ["verbose=false", "input=sm-env", "password=pw"], sysprops=sp,
                      env_extra={SALT_ENV: "NativePRNG"}, classpath=_cp(ft_build["plain_jar"]))
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert _recorded(log) == ["RECORDING getSecureRandom NativePRNG"], _recorded(log)
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + enc.stdout.strip(), "password=pw"])
        assert dec.stdout.strip() == "sm-env", dec.stderr

    def test_sm_denied_env_falls_back_to_config_file(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_sm2.log")
        cfg = tmp_ft / "ftrun-sm.properties"
        cfg.write_text("%s=NativePRNG\n" % SALT_PROP)
        sp = _policy(tmp_ft, extra_perms=[_prop_read("jasypt.crypto.provider"),
                                          _prop_read("jasypt.crypto.config")],
                     readable_files=[ft_build["plain_jar"], str(cfg)], writable_files=[log])
        sp.update({"jasypt.crypto.provider": REC, "ftrun.log": log, "jasypt.crypto.config": str(cfg)})
        enc = run_cli(ENCRYPT, ["verbose=false", "input=sm-file", "password=pw"], sysprops=sp,
                      env_extra={SALT_ENV: "FTRUN-BOGUS-ENV-DENIED"},
                      classpath=_cp(ft_build["plain_jar"]))
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert _recorded(log) == ["RECORDING getSecureRandom NativePRNG"], _recorded(log)
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + enc.stdout.strip(), "password=pw"])
        assert dec.stdout.strip() == "sm-file", dec.stderr

    def test_sm_all_policy_sources_denied_uses_default(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_sm3.log")
        sp = _policy(tmp_ft, extra_perms=[_prop_read("jasypt.crypto.provider")],
                     readable_files=[ft_build["plain_jar"]], writable_files=[log])
        sp.update({"jasypt.crypto.provider": REC, "ftrun.log": log, SALT_PROP: "FTRUN-BOGUS-SP"})
        enc = run_cli(ENCRYPT, ["verbose=false", "input=sm-default", "password=pw"], sysprops=sp,
                      env_extra={SALT_ENV: "FTRUN-BOGUS-ENV"}, classpath=_cp(ft_build["plain_jar"]))
        assert enc.returncode == 0 and enc.stderr.strip() == "", enc.stderr
        assert _recorded(log) == ["RECORDING getSecureRandom SHA1PRNG"], _recorded(log)
        dec = run_cli(DECRYPT, ["verbose=false", "input=" + enc.stdout.strip(), "password=pw"])
        assert dec.stdout.strip() == "sm-default", dec.stderr

    def test_sm_denied_provider_sysprop_falls_back_to_serviceloader(self, ft_build, tmp_ft):
        sp = _policy(tmp_ft, readable_files=[ft_build["svc_jar"], ft_build["plain_jar"]])
        sp.update({"jasypt.crypto.provider": REC})
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"], sysprops=sp,
                    classpath=_cp(ft_build["svc_jar"], ft_build["plain_jar"]))
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        assert "FTRUN-SERVICELOADER" in r.stdout
        assert "FTRUN-RECORDING" not in r.stdout

    def test_sm_denied_provider_sysprop_ignores_invalid_class(self, tmp_ft):
        sp = _policy(tmp_ft)
        sp.update({"jasypt.crypto.provider": "com.ftrun.DoesNotExist"})
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"], sysprops=sp)
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        assert "PBEWITHMD5ANDDES" in r.stdout and "FTRUN" not in r.stdout

    def test_sm_explicit_invalid_provider_still_fails_loudly(self, tmp_ft):
        sp = _policy(tmp_ft, extra_perms=[_prop_read("jasypt.crypto.provider")])
        sp.update({"jasypt.crypto.provider": "com.ftrun.DoesNotExist"})
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"], sysprops=sp)
        assert r.stdout.strip() == ""
        assert ('Cannot use class "com.ftrun.DoesNotExist" specified by system property '
                '"jasypt.crypto.provider" as org.jasypt.crypto.CryptoProvider: class not found') in r.stderr

    def test_sm_explicit_config_file_unreadable_fails_loudly(self, tmp_ft):
        cfg = tmp_ft / "ftrun-unreadable.properties"
        cfg.write_text("%s=NativePRNG\n" % SALT_PROP)
        # property readable, but no FilePermission for the file => SecurityException on open
        sp = _policy(tmp_ft, extra_perms=[_prop_read("jasypt.crypto.config")])
        sp.update({"jasypt.crypto.config": str(cfg)})
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"], sysprops=sp)
        assert r.stdout.strip() == ""
        assert "Cannot read jasypt crypto configuration file" in r.stderr
        assert 'specified by system property "jasypt.crypto.config"' in r.stderr

    def test_sm_explicit_bogus_algorithm_still_fails(self, tmp_ft):
        sp = _policy(tmp_ft, extra_perms=[_prop_read(SALT_PROP)])
        sp.update({SALT_PROP: "FTRUN-BOGUS-SM-VISIBLE"})
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"], sysprops=sp)
        assert r.stdout.strip() == ""
        assert "FTRUN-BOGUS-SM-VISIBLE SecureRandom not available" in r.stderr
