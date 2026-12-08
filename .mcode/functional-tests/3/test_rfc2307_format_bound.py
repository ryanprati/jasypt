"""password.rfc2307.* profiles are format-bound: overriding algorithm /
iterations / saltSizeBytes / outputType raises EncryptionInitializationException
(design decision 1, approach 1); defaults keep the {MD5}/{SMD5}/{SHA}/{SSHA}
format; the provider stays swappable (see test_digest_provider_routing)."""
import base64

import pytest

from m3cli import b64t, harness, ok, oracle

EIE = "EXCEPTION org.jasypt.exceptions.EncryptionInitializationException: "

OVERRIDES = [
    ("RFC2307MD5", "password.rfc2307.md5", "algorithm", "SHA-256", "MD5"),
    ("RFC2307SMD5", "password.rfc2307.smd5", "saltSizeBytes", "16", "8"),
    ("RFC2307SHA", "password.rfc2307.sha", "iterations", "1000", "1"),
    ("RFC2307SSHA", "password.rfc2307.ssha", "outputType", "hexadecimal", "base64"),
    ("RFC2307SSHA", "password.rfc2307.ssha", "algorithm", "SHA-256", "SHA-1"),
]


@pytest.mark.parametrize("spec,profile,key,value,builtin", OVERRIDES,
                         ids=["%s-%s" % (o[0], o[2]) for o in OVERRIDES])
def test_format_bound_override_sysprop_rejected(ft3, spec, profile, key, value, builtin):
    r = harness(ft3["cp"], "pw-encrypt", spec, b64t("pw"),
                sysprops={"jasypt.crypto.%s.%s" % (profile, key): value})
    assert r.returncode == 3 and r.stdout.strip() == ""
    assert r.stderr.startswith(EIE), r.stderr
    assert ('Crypto policy profile "%s" is format-bound: key "%s" cannot be changed from "%s" to "%s"'
            % (profile, key, builtin, value)) in r.stderr, r.stderr


def test_format_bound_override_env_rejected_on_check(ft3):
    r = harness(ft3["cp"], "pw-check", "RFC2307SHA", b64t("jasypt"), "{SHA}nX5L6A1wOrU69lXOGEoYYe+jkz8=",
                env_extra={"JASYPT_CRYPTO_PASSWORD_RFC2307_SHA_ALGORITHM": "SHA-512"})
    assert r.returncode == 3
    assert "is format-bound" in r.stderr and "environment variable" in r.stderr, r.stderr


def test_format_bound_override_config_file_rejected(ft3, tmp_path):
    cfg = tmp_path / "ftrun3-rfc.properties"
    cfg.write_text("jasypt.crypto.password.rfc2307.smd5.algorithm=SHA-1\n")
    r = harness(ft3["cp"], "pw-encrypt", "RFC2307SMD5", b64t("pw"),
                sysprops={"jasypt.crypto.config": str(cfg)})
    assert r.returncode == 3
    assert "password.rfc2307.smd5" in r.stderr and "is format-bound" in r.stderr, r.stderr


def test_same_value_override_accepted(ft3):
    r = harness(ft3["cp"], "pw-encrypt", "RFC2307SHA", b64t("jasypt"),
                sysprops={"jasypt.crypto.password.rfc2307.sha.algorithm": "SHA-1"})
    assert ok(r), r.stderr
    assert r.stdout.strip() == "{SHA}nX5L6A1wOrU69lXOGEoYYe+jkz8="


@pytest.mark.parametrize("spec,prefix,alg,salt", [
    ("RFC2307MD5", "{MD5}", "MD5", 0), ("RFC2307SMD5", "{SMD5}", "MD5", 8),
    ("RFC2307SHA", "{SHA}", "SHA-1", 0), ("RFC2307SSHA", "{SSHA}", "SHA-1", 8)])
def test_rfc2307_default_format(ft3, spec, prefix, alg, salt):
    r = harness(ft3["cp"], "pw-encrypt", spec, b64t("ldap-pw"))
    assert ok(r), r.stderr
    out = r.stdout.strip()
    assert out.startswith(prefix)
    raw = base64.b64decode(out[len(prefix):])
    # RFC2307 salted format: digest || salt, single iteration
    dig, s = raw[:len(raw) - salt], raw[len(raw) - salt:]
    assert dig == oracle(alg, "ldap-pw", s, 1, invert_msg=True)
    c = harness(ft3["cp"], "pw-check", spec, b64t("ldap-pw"), out)
    assert c.stdout.strip() == "true"
    w = harness(ft3["cp"], "pw-check", spec, b64t("ldap-WRONG"), out)
    assert w.stdout.strip() == "false"
