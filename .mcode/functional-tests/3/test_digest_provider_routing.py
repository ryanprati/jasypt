"""Global provider selection (-Djasypt.crypto.provider / ServiceLoader) and the
per-instance override now also serve digests: every MessageDigest used by the
digest CLI, Standard/Pooled digesters, util Digester and password encryptors
(including RFC2307) is obtained from the CryptoProvider SPI."""
import base64

import pytest

from m3cli import (PROVIDER_PROP, RECORDING, SWAP, ZERO_SALT, b64t, digest_cli, harness, ok,
                   oracle, read_log, verify_salted_b64)


def digest_lines(log):
    return [l for l in read_log(log) if "getMessageDigest" in l]


class TestDigestCliProviderRouting:

    def test_sysprop_recording_provider_serves_cli_digest(self, ft3, log_path):
        r = digest_cli("route", sysprops={PROVIDER_PROP: RECORDING, "ftrun3.log": log_path},
                       classpath=ft3["cp"])
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "route")
        assert "GLOBAL getMessageDigest MD5 default" in digest_lines(log_path)

    def test_sysprop_swap_provider_changes_cli_output(self, ft3, log_path):
        # provider hands out SHA-256 for an MD5 request: output must be SHA-256-sized
        r = digest_cli("route", [ZERO_SALT], sysprops={PROVIDER_PROP: SWAP, "ftrun3.log": log_path},
                       classpath=ft3["cp"])
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("SHA-256", "route", b"\0" * 8)).decode()
        assert "SWAP getMessageDigest MD5 default -> SHA-256" in digest_lines(log_path)

    def test_serviceloader_provider_serves_cli_digest(self, ft3, log_path):
        r = digest_cli("route", [ZERO_SALT], sysprops={"ftrun3.log": log_path}, classpath=ft3["svc_cp"])
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("SHA-256", "route", b"\0" * 8)).decode()
        assert any(l.startswith("SWAP getMessageDigest MD5") for l in digest_lines(log_path))

    def test_sysprop_beats_serviceloader_for_digest(self, ft3, log_path):
        r = digest_cli("route", [ZERO_SALT], sysprops={PROVIDER_PROP: RECORDING, "ftrun3.log": log_path},
                       classpath=ft3["svc_cp"])
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", "route", b"\0" * 8)).decode()
        lines = digest_lines(log_path)
        assert "GLOBAL getMessageDigest MD5 default" in lines and not any("SWAP" in l for l in lines)

    def test_provider_name_arg_passed_as_provider_ref(self, ft3, log_path):
        r = digest_cli("route", ["providerName=SUN", "algorithm=SHA-256"],
                       sysprops={PROVIDER_PROP: RECORDING, "ftrun3.log": log_path}, classpath=ft3["cp"])
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "route")
        assert "GLOBAL getMessageDigest SHA-256 name:SUN" in digest_lines(log_path)

    def test_unknown_provider_name_reports_error(self):
        r = digest_cli("route", ["providerName=FTRUN-NO-SUCH-PROVIDER"])
        assert r.stdout.strip() == ""
        assert "ERROR" in r.stderr and "FTRUN-NO-SUCH-PROVIDER" in r.stderr, r.stderr

    def test_bad_provider_class_fails_digest_clearly(self):
        r = digest_cli("route", sysprops={PROVIDER_PROP: "com.ftrun3.DoesNotExist"})
        assert r.stdout.strip() == ""
        assert 'Cannot use class "com.ftrun3.DoesNotExist"' in r.stderr, r.stderr

    def test_no_provider_jca_default(self, ft3, log_path):
        r = digest_cli("route", [ZERO_SALT], sysprops={"ftrun3.log": log_path}, classpath=ft3["cp"])
        assert ok(r), r.stderr
        assert r.stdout.strip() == base64.b64encode(oracle("MD5", "route", b"\0" * 8)).decode()
        assert digest_lines(log_path) == []


ROUTED = [
    # (harness args, expected MessageDigest algorithm requested)
    (["pw-encrypt", "Basic", b64t("pw")], "MD5"),
    (["pw-encrypt", "Strong", b64t("pw")], "SHA-256"),
    (["pw-encrypt", "Configurable:SHA-1", b64t("pw")], "SHA-1"),
    (["pw-encrypt", "Configurable:plainDigest", b64t("pw")], "MD5"),
    (["pw-encrypt", "RFC2307MD5", b64t("pw")], "MD5"),
    (["pw-encrypt", "RFC2307SMD5", b64t("pw")], "MD5"),
    (["pw-encrypt", "RFC2307SHA", b64t("pw")], "SHA-1"),
    (["pw-encrypt", "RFC2307SSHA", b64t("pw")], "SHA-1"),
    (["plain-digest", "default", b64t("pw")], "MD5"),
    (["plain-digest", "SHA-512", b64t("pw")], "SHA-512"),
    (["str-digest", b64t("pw")], "MD5"),
    (["byte-digest", b64t("pw")], "MD5"),
    (["pooled-digest", b64t("pw")], "MD5"),
]


@pytest.mark.parametrize("args,alg", ROUTED, ids=[" ".join(a[:2]) for a, _ in ROUTED])
def test_library_hashing_routes_through_global_provider(ft3, log_path, args, alg):
    r = harness(ft3["cp"], *args, sysprops={PROVIDER_PROP: RECORDING, "ftrun3.log": log_path})
    assert ok(r), r.stderr
    lines = digest_lines(log_path)
    assert any(l.startswith("GLOBAL getMessageDigest %s " % alg) for l in lines), lines


def test_rfc2307_provider_swappable(ft3, log_path):
    # format-bound profiles still allow swapping the provider
    r = harness(ft3["cp"], "pw-encrypt", "RFC2307SHA", b64t("jasypt"),
                sysprops={PROVIDER_PROP: SWAP, "ftrun3.log": log_path})
    assert ok(r), r.stderr
    assert r.stdout.strip() == "{SHA}" + base64.b64encode(oracle("SHA-256", b"jasypt", b"", 1)).decode()


def test_password_check_routes_through_provider(ft3, log_path):
    enc = harness(ft3["cp"], "pw-encrypt", "Basic", b64t("pw")).stdout.strip()
    r = harness(ft3["cp"], "pw-check", "Basic", b64t("pw"), enc,
                sysprops={PROVIDER_PROP: RECORDING, "ftrun3.log": log_path})
    assert r.returncode == 0 and r.stdout.strip() == "true", r.stderr
    assert any(l.startswith("GLOBAL getMessageDigest MD5") for l in digest_lines(log_path))


class TestPerInstanceProvider:

    def test_set_crypto_provider_on_digester_beats_global(self, ft3, log_path):
        r = harness(ft3["cp"], "instance-provider", "INSTANCE", b64t("pw"),
                    sysprops={PROVIDER_PROP: SWAP, "ftrun3.log": log_path})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "pw")      # not swapped to SHA-256
        lines = digest_lines(log_path)
        assert any(l.startswith("INSTANCE getMessageDigest MD5") for l in lines), lines
        assert not any(l.startswith("SWAP") for l in lines), lines

    def test_crypto_provider_aware_config(self, ft3, log_path):
        r = harness(ft3["cp"], "config-provider", "CONFIG", b64t("pw"),
                    sysprops={"ftrun3.log": log_path})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "MD5", "pw")
        assert any(l.startswith("CONFIG getMessageDigest MD5") for l in digest_lines(log_path))
