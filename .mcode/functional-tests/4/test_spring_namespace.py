"""Spring XML encryption namespace (jasypt-spring3 / spring31 / spring4):
new optional "profile" and "crypto-provider" attributes, exercised in a REAL
Spring application context (FtSpringHarness, run with the built module jar and
its Spring dependencies). Namespace URI and schema location are unchanged.

Independent verification: ciphertexts produced by the Spring beans are
decrypted by the core CLI with an explicit algorithm (proves which algorithm
the profile selected), digests are recomputed with python hashlib, and
FtRecordingProvider beans log every JCA request routed through them.
"""
import pytest

from m4cli import (AES, DES, RANDOM_IV, SPRING_HARNESS, TDES, decrypt, ok, parse_ops,
                   provider_bean, read_log, run_java, spring_xml, verify_salted_b64)

MODULES = ["spring3", "spring31", "spring4"]
PW = "ftrun4-spring-pw"


def run_ctx(spring_cp, module, xml, ops, sysprops=None, log=None):
    props = dict(sysprops or {})
    if log:
        props["ftrun4.log"] = log
    return run_java(SPRING_HARNESS, [xml] + list(ops), sysprops=props,
                    classpath=spring_cp("jasypt-" + module))


@pytest.fixture(params=MODULES)
def module(request):
    return request.param


class TestBackwardCompatibility:

    def test_context_without_new_attributes_keeps_defaults(self, module, spring_cp, tmp_path):
        """An existing-style context (no profile / crypto-provider) still starts and
        keeps the defaults: PBEWithMD5AndDES (decryptable by the default CLI) and the
        MD5/1000/8 digest."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s"/>
  <encryption:string-digester id="dig"/>
  <encryption:encryptor-config id="cfg" password="%s" algorithm="%s"/>
  <encryption:string-encryptor id="cfgEnc" config-bean="cfg"/>
""" % (PW, PW, TDES))
        r = run_ctx(spring_cp, module, xml,
                    ["encrypt|enc|ftrun4-bc", "digest|dig|ftrun4-bc", "encrypt|cfgEnc|ftrun4-cfg"])
        assert r.returncode == 0, r.stderr
        res = parse_ops(r.stdout)
        d = decrypt(res[("encrypt", "enc")], PW)
        assert ok(d) and d.stdout.strip() == "ftrun4-bc", d.stderr
        assert verify_salted_b64(res[("digest", "dig")], "MD5", "ftrun4-bc", 8, 1000)
        d2 = decrypt(res[("encrypt", "cfgEnc")], PW, ["algorithm=" + TDES])
        assert ok(d2) and d2.stdout.strip() == "ftrun4-cfg", d2.stderr


class TestProfileAttribute:

    def test_profile_supplies_algorithm(self, module, spring_cp, tmp_path):
        """profile="pbe.strong" -> PBEWithMD5AndTripleDES."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" profile="pbe.strong"/>
""" % PW)
        r = run_ctx(spring_cp, module, xml, ["encrypt|enc|ftrun4-strong"])
        assert r.returncode == 0, r.stderr
        c = parse_ops(r.stdout)[("encrypt", "enc")]
        d = decrypt(c, PW, ["algorithm=" + TDES])
        assert ok(d) and d.stdout.strip() == "ftrun4-strong", d.stderr
        d_des = decrypt(c, PW)
        assert d_des.stdout.strip() != "ftrun4-strong"

    def test_profile_aes256_supplies_algorithm_and_iv(self, module, spring_cp, tmp_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" profile="pbe.aes256"/>
""" % PW)
        r = run_ctx(spring_cp, module, xml, ["encrypt|enc|ftrun4-aes"])
        assert r.returncode == 0, r.stderr
        c = parse_ops(r.stdout)[("encrypt", "enc")]
        d = decrypt(c, PW, ["algorithm=" + AES, RANDOM_IV])
        assert ok(d) and d.stdout.strip() == "ftrun4-aes", d.stderr

    def test_explicit_algorithm_wins_over_profile(self, module, spring_cp, tmp_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" profile="pbe.strong" algorithm="%s"/>
""" % (PW, DES))
        r = run_ctx(spring_cp, module, xml, ["encrypt|enc|ftrun4-explicit"])
        assert r.returncode == 0, r.stderr
        d = decrypt(parse_ops(r.stdout)[("encrypt", "enc")], PW)
        assert ok(d) and d.stdout.strip() == "ftrun4-explicit", d.stderr

    def test_config_bean_wins_over_profile(self, module, spring_cp, tmp_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:encryptor-config id="cfg" password="%s" algorithm="%s"/>
  <encryption:string-encryptor id="enc" profile="pbe.strong" config-bean="cfg"/>
""" % (PW, DES))
        r = run_ctx(spring_cp, module, xml, ["encrypt|enc|ftrun4-cfgwin"])
        assert r.returncode == 0, r.stderr
        d = decrypt(parse_ops(r.stdout)[("encrypt", "enc")], PW)
        assert ok(d) and d.stdout.strip() == "ftrun4-cfgwin", d.stderr

    def test_profile_follows_sysprop_override(self, module, spring_cp, tmp_path):
        """The profile's values can be overridden externally:
        -Djasypt.crypto.pbe.strong.algorithm=PBEWithSHA1AndDESede."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" profile="pbe.strong"/>
""" % PW)
        r = run_ctx(spring_cp, module, xml, ["encrypt|enc|ftrun4-ovr"],
                    sysprops={"jasypt.crypto.pbe.strong.algorithm": "PBEWithSHA1AndDESede"})
        assert r.returncode == 0, r.stderr
        c = parse_ops(r.stdout)[("encrypt", "enc")]
        d = decrypt(c, PW, ["algorithm=PBEWithSHA1AndDESede"])
        assert ok(d) and d.stdout.strip() == "ftrun4-ovr", d.stderr

    def test_digester_profile_password_strong(self, module, spring_cp, tmp_path):
        """profile="password.strong" -> SHA-256, 100000 iterations, 16-byte salt."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-digester id="dig" profile="password.strong"/>
""")
        r = run_ctx(spring_cp, module, xml, ["digest|dig|ftrun4-pwd"])
        assert r.returncode == 0, r.stderr
        out = parse_ops(r.stdout)[("digest", "dig")]
        assert verify_salted_b64(out, "SHA-256", "ftrun4-pwd", 16, 100000), out

    def test_digester_explicit_algorithm_wins(self, module, spring_cp, tmp_path):
        """profile="password.strong" algorithm="SHA-1": the explicit algorithm wins,
        the remaining values (100000 iterations, 16-byte salt) come from the profile."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-digester id="dig" profile="password.strong" algorithm="SHA-1"/>
""")
        r = run_ctx(spring_cp, module, xml, ["digest|dig|ftrun4-sha1"])
        assert r.returncode == 0, r.stderr
        out = parse_ops(r.stdout)[("digest", "dig")]
        assert verify_salted_b64(out, "SHA-1", "ftrun4-sha1", 16, 100000), out

    @pytest.mark.parametrize("element,profile,needle", [
        ("string-encryptor", "pbe.nonexistent", "Unknown crypto policy profile"),
        ("string-encryptor", "password.strong", "cannot be used for a PBE encryptor"),
        ("string-digester", "pbe.strong", "cannot be used for a digester"),
        ("byte-digester", "nope", "Unknown crypto policy profile"),
    ])
    def test_unknown_or_wrong_kind_profile_fails_startup(self, module, spring_cp, tmp_path,
                                                         element, profile, needle):
        pw = ' password="%s"' % PW if "encryptor" in element else ""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:%s id="bad"%s profile="%s"/>
""" % (element, pw, profile))
        r = run_ctx(spring_cp, module, xml, ["class|bad|-"])
        assert r.returncode == 3, r.stdout
        assert "STARTED" not in r.stdout
        assert needle in r.stderr and profile in r.stderr, r.stderr

    def test_invalid_external_profile_value_fails_startup(self, module, spring_cp, tmp_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" profile="pbe.strong"/>
""" % PW)
        r = run_ctx(spring_cp, module, xml, ["class|enc|-"],
                    sysprops={"jasypt.crypto.pbe.strong.iterations": "abc"})
        assert r.returncode == 3, r.stdout
        assert "STARTED" not in r.stdout
        assert "pbe.strong" in r.stderr and "iterations" in r.stderr, r.stderr


class TestCryptoProviderAttribute:

    def test_all_element_kinds_route_through_referenced_provider(self, module, spring_cp,
                                                                 tmp_path, log_path):
        """crypto-provider on byte/string/big-decimal/big-integer encryptors and
        byte/string digesters (incl. pooled): every JCA request goes to the
        referenced bean, with the algorithm selected by the profile."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  %s %s %s %s %s %s %s
  <encryption:string-encryptor id="sEnc" password="%s" profile="pbe.strong" crypto-provider="pS"/>
  <encryption:byte-encryptor id="bEnc" password="%s" crypto-provider="pB"/>
  <encryption:big-decimal-encryptor id="bdEnc" password="%s" profile="pbe.basic" crypto-provider="pBD"/>
  <encryption:big-integer-encryptor id="biEnc" password="%s" profile="pbe.strong" crypto-provider="pBI"/>
  <encryption:string-encryptor id="poolEnc" password="%s" pool-size="2" profile="pbe.aes256" crypto-provider="pPool"/>
  <encryption:byte-digester id="bDig" profile="digest.default" crypto-provider="pBDig"/>
  <encryption:string-digester id="sDig" pool-size="2" profile="password.strong" crypto-provider="pSDig"/>
""" % (provider_bean("pS", "S"), provider_bean("pB", "B"), provider_bean("pBD", "BD"),
       provider_bean("pBI", "BI"), provider_bean("pPool", "POOL"), provider_bean("pBDig", "BDIG"),
       provider_bean("pSDig", "SDIG"), PW, PW, PW, PW, PW))
        r = run_ctx(spring_cp, module, xml,
                    ["roundtrip|sEnc|ftrun4-s", "roundtrip|bEnc|ftrun4-b", "roundtrip|bdEnc|12.345",
                     "roundtrip|biEnc|123456789", "roundtrip|poolEnc|ftrun4-pool",
                     "digest|bDig|ftrun4-bd", "digest|sDig|ftrun4-sd"], log=log_path)
        assert r.returncode == 0, r.stderr
        res = parse_ops(r.stdout)
        assert res[("roundtrip", "sEnc")] == "ftrun4-s"
        assert res[("roundtrip", "bEnc")] == "ftrun4-b"
        assert res[("roundtrip", "bdEnc")] == "12.345"
        assert res[("roundtrip", "biEnc")] == "123456789"
        assert res[("roundtrip", "poolEnc")] == "ftrun4-pool"
        assert verify_salted_b64(res[("digest", "sDig")], "SHA-256", "ftrun4-sd", 16, 100000)
        assert verify_salted_b64(res[("digest", "bDig")], "MD5", "ftrun4-bd", 8, 1000)
        log = read_log(log_path)
        expected = {
            "S": "getSecretKeyFactory " + TDES, "B": "getSecretKeyFactory " + DES,
            "BD": "getSecretKeyFactory " + DES, "BI": "getSecretKeyFactory " + TDES,
            "POOL": "getSecretKeyFactory " + AES, "BDIG": "getMessageDigest MD5",
            "SDIG": "getMessageDigest SHA-256",
        }
        for marker, line in expected.items():
            assert (marker + " " + line) in log, (marker, log)
        assert not any(l.startswith("GLOBAL ") for l in log), log

    def test_encryptor_config_provider_and_element_precedence(self, module, spring_cp,
                                                              tmp_path, log_path):
        """crypto-provider on encryptor-config is used through config-bean; a
        crypto-provider on the encryptor element takes precedence over it."""
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  %s %s %s
  <encryption:encryptor-config id="cfg" password="%s" crypto-provider="pCfg"/>
  <encryption:string-encryptor id="viaCfg" config-bean="cfg"/>
  <encryption:encryptor-config id="cfg2" password="%s" crypto-provider="pCfg2"/>
  <encryption:string-encryptor id="viaElem" config-bean="cfg2" crypto-provider="pElem"/>
""" % (provider_bean("pCfg", "CFG"), provider_bean("pCfg2", "CFG2"), provider_bean("pElem", "ELEM"),
       PW, PW))
        r = run_ctx(spring_cp, module, xml,
                    ["roundtrip|viaCfg|ftrun4-cfg", "roundtrip|viaElem|ftrun4-elem"], log=log_path)
        assert r.returncode == 0, r.stderr
        res = parse_ops(r.stdout)
        assert res[("roundtrip", "viaCfg")] == "ftrun4-cfg"
        assert res[("roundtrip", "viaElem")] == "ftrun4-elem"
        markers = set(l.split(" ", 1)[0] for l in read_log(log_path))
        assert "CFG" in markers and "ELEM" in markers, read_log(log_path)
        assert "CFG2" not in markers, read_log(log_path)

    def test_digester_config_provider(self, module, spring_cp, tmp_path, log_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  %s
  <encryption:digester-config id="dcfg" algorithm="SHA-1" crypto-provider="pDCfg"/>
  <encryption:string-digester id="dig" config-bean="dcfg"/>
""" % provider_bean("pDCfg", "DCFG"))
        r = run_ctx(spring_cp, module, xml, ["digest|dig|ftrun4-dcfg"], log=log_path)
        assert r.returncode == 0, r.stderr
        out = parse_ops(r.stdout)[("digest", "dig")]
        assert verify_salted_b64(out, "SHA-1", "ftrun4-dcfg", 8, 1000), out
        assert "DCFG getMessageDigest SHA-1" in read_log(log_path), read_log(log_path)

    def test_crypto_provider_unknown_bean_fails_startup(self, module, spring_cp, tmp_path):
        xml = spring_xml(str(tmp_path / "ctx.xml"), module, """
  <encryption:string-encryptor id="enc" password="%s" crypto-provider="noSuchProviderBean"/>
""" % PW)
        r = run_ctx(spring_cp, module, xml, ["class|enc|-"])
        assert r.returncode == 3, r.stdout
        assert "noSuchProviderBean" in r.stderr, r.stderr
