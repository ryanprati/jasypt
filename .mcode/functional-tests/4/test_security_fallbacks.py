"""Spring Security 2/3/4 and Acegi password encoder fallbacks: with no
encryptor/digester configured, PasswordEncoder falls back to
new BasicPasswordEncryptor() (password.basic profile) and PBEPasswordEncoder to
new BasicTextEncryptor() (pbe.basic profile). A system property override of the
profile changes the fallback algorithm with no code change.

Driven by FtSecurityHarness with the built module jar + its dependencies.
Independent verification: python hashlib recomputes the digests, and the core
CLI decrypts the PBE output with an explicit algorithm.
"""
import pytest

from m4cli import DES, SECURITY_HARNESS, TDES, decrypt, kv, ok, run_java, verify_salted_b64

DIGEST_ENCODERS = [
    ("jasypt-springsecurity2", "org.jasypt.spring.security2.PasswordEncoder"),
    ("jasypt-springsecurity2", "org.jasypt.springsecurity2.providers.encoding.PasswordEncoder"),
    ("jasypt-springsecurity3", "org.jasypt.spring.security3.PasswordEncoder"),
    ("jasypt-springsecurity3", "org.jasypt.springsecurity3.authentication.encoding.PasswordEncoder"),
    ("jasypt-springsecurity4", "org.jasypt.springsecurity4.crypto.password.PasswordEncoder"),
    ("jasypt-acegisecurity", "org.jasypt.acegisecurity.PasswordEncoder"),
    ("jasypt-acegisecurity", "org.jasypt.spring.security.PasswordEncoder"),
]
PBE_ENCODERS = [(m, c.replace(".PasswordEncoder", ".PBEPasswordEncoder")) for m, c in DIGEST_ENCODERS]

RAW = "ftrun4 user password"
FALLBACK_PW = "ftrun4-fallback-pw"


def ids(params):
    return [c.rsplit(".", 2)[-2] + "." + c.rsplit(".", 1)[-1] + "@" + m.replace("jasypt-", "")
            for m, c in params]


class TestPasswordEncoderFallback:

    @pytest.mark.parametrize("module,cls", DIGEST_ENCODERS, ids=ids(DIGEST_ENCODERS))
    def test_default_fallback_md5(self, security_cp, module, cls):
        r = run_java(SECURITY_HARNESS, ["digest-encode", cls, RAW], classpath=security_cp(module))
        assert r.returncode == 0, r.stderr
        out = kv(r.stdout)
        assert out["fallback"] == "org.jasypt.util.password.BasicPasswordEncryptor"
        assert out["valid"] == "true"
        assert verify_salted_b64(out["encoded"], "MD5", RAW, 8, 1000), out

    @pytest.mark.parametrize("module,cls", DIGEST_ENCODERS, ids=ids(DIGEST_ENCODERS))
    def test_sysprop_override_switches_fallback_to_sha256(self, security_cp, module, cls):
        props = {"jasypt.crypto.password.basic.algorithm": "SHA-256"}
        r = run_java(SECURITY_HARNESS, ["digest-encode", cls, RAW], sysprops=props,
                     classpath=security_cp(module))
        assert r.returncode == 0, r.stderr
        out = kv(r.stdout)
        assert out["valid"] == "true"
        assert verify_salted_b64(out["encoded"], "SHA-256", RAW, 8, 1000), out
        # a digest made under the override is not accepted by the default (MD5)
        # fallback: the unchanged digester rejects the longer SHA-256 digest with
        # EncryptionOperationNotPossibleException (baseline length check)
        v = run_java(SECURITY_HARNESS, ["digest-valid", cls, RAW, out["encoded"]],
                     classpath=security_cp(module))
        assert "valid=true" not in v.stdout
        assert (v.returncode == 0 and kv(v.stdout)["valid"] == "false") or (
            v.returncode == 3 and "EncryptionOperationNotPossibleException" in v.stderr), \
            v.stdout + v.stderr


class TestPBEPasswordEncoderFallback:

    @pytest.mark.parametrize("module,cls", PBE_ENCODERS, ids=ids(PBE_ENCODERS))
    def test_default_fallback_des(self, security_cp, module, cls):
        r = run_java(SECURITY_HARNESS, ["pbe-encode", cls, RAW, FALLBACK_PW],
                     classpath=security_cp(module))
        assert r.returncode == 0, r.stderr
        out = kv(r.stdout)
        assert out["fallback"] == "org.jasypt.util.text.BasicTextEncryptor"
        assert out["valid"] == "true"
        d = decrypt(out["encoded"], FALLBACK_PW, ["algorithm=" + DES])
        assert ok(d) and d.stdout.strip() == RAW, d.stderr

    @pytest.mark.parametrize("module,cls", PBE_ENCODERS, ids=ids(PBE_ENCODERS))
    def test_sysprop_override_switches_fallback_to_tripledes(self, security_cp, module, cls):
        props = {"jasypt.crypto.pbe.basic.algorithm": TDES}
        r = run_java(SECURITY_HARNESS, ["pbe-encode", cls, RAW, FALLBACK_PW], sysprops=props,
                     classpath=security_cp(module))
        assert r.returncode == 0, r.stderr
        out = kv(r.stdout)
        assert out["valid"] == "true"
        d = decrypt(out["encoded"], FALLBACK_PW, ["algorithm=" + TDES])
        assert ok(d) and d.stdout.strip() == RAW, d.stderr
        d_des = decrypt(out["encoded"], FALLBACK_PW, ["algorithm=" + DES])
        assert d_des.stdout.strip() != RAW

    def test_fallback_without_password_cannot_encode(self, security_cp):
        """Unchanged behaviour: the fallback BasicTextEncryptor has no password."""
        r = run_java(SECURITY_HARNESS,
                     ["digest-valid", "org.jasypt.springsecurity3.authentication.encoding.PBEPasswordEncoder",
                      RAW, "x"], classpath=security_cp("jasypt-springsecurity3"))
        assert r.returncode == 3
        assert "EncryptionInitializationException" in r.stderr or "Password" in r.stderr, r.stderr
