"""PBE CLI operations obtain SecretKeyFactory, Ciphers and PBE parameter specs
from the CryptoProvider SPI selected with -Djasypt.crypto.provider=<FQCN>.

ftrun2.FtPbeRecordingProvider (compiled in a temp dir) logs every SPI call to
the file named by -Dftrun2.log; ftrun2.FtRefusingCipherProvider refuses every
Cipher request.
"""
from m2cli import (AES, CORE_JAR, PROP_PREFIX, RANDOM_IV, ZERO_SALT, decrypt, encrypt,
                   golden_des, ok, read_log)

PROP = "jasypt.crypto.provider"
REC = "ftrun2.FtPbeRecordingProvider"
PW = "ftrun2-pw"


def _props(log, extra=None):
    p = {PROP: REC, "ftrun2.log": log}
    p.update(extra or {})
    return p


def _pbe_calls(log):
    return [l for l in read_log(log) if not l.startswith("getSecureRandom")]


class TestRecordingProvider:

    def test_default_encrypt_routes_through_spi(self, ft2_build, tmp_path):
        log = str(tmp_path / "enc.log")
        e = encrypt("m2-spi", PW, sysprops=_props(log), classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        calls = _pbe_calls(log)
        assert calls[:3] == ["getSecretKeyFactory PBEWithMD5AndDES default",
                             "getCipher PBEWithMD5AndDES default",
                             "getCipher PBEWithMD5AndDES default"], calls
        assert "createPBEParameterSpec salt=8 iterations=1000 iv=0" in calls, calls
        assert "getSecureRandom SHA1PRNG" in read_log(log)
        d = decrypt(e.stdout.strip(), PW)
        assert ok(d) and d.stdout.strip() == "m2-spi", d.stderr

    def test_default_decrypt_routes_through_spi(self, ft2_build, tmp_path):
        log = str(tmp_path / "dec.log")
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops=_props(log), classpath=ft2_build["cp"])
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory PBEWithMD5AndDES default" in calls, calls
        assert "createPBEParameterSpec salt=8 iterations=1000 iv=0" in calls, calls

    def test_explicit_algorithm_and_iterations_reach_spi(self, ft2_build, tmp_path):
        log = str(tmp_path / "tdes.log")
        e = encrypt("m2-spi", PW, ["algorithm=PBEWithMD5AndTripleDES", "keyObtentionIterations=1234"],
                    sysprops=_props(log), classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory PBEWithMD5AndTripleDES default" in calls, calls
        assert calls.count("getCipher PBEWithMD5AndTripleDES default") == 2, calls
        assert "createPBEParameterSpec salt=8 iterations=1234 iv=0" in calls, calls

    def test_policy_default_reaches_spi(self, ft2_build, tmp_path):
        log = str(tmp_path / "pol.log")
        e = encrypt("m2-spi", PW, sysprops=_props(log, {PROP_PREFIX + "algorithm": "PBEWithSHA1AndDESede",
                                                         PROP_PREFIX + "iterations": "777"}),
                    classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory PBEWithSHA1AndDESede default" in calls, calls
        assert "createPBEParameterSpec salt=8 iterations=777 iv=0" in calls, calls

    def test_provider_name_passed_as_provider_ref(self, ft2_build, tmp_path):
        log = str(tmp_path / "name.log")
        e = encrypt("m2-spi", PW, ["providerName=SunJCE"], sysprops=_props(log),
                    classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory PBEWithMD5AndDES name:SunJCE" in calls, calls
        assert calls.count("getCipher PBEWithMD5AndDES name:SunJCE") == 2, calls

    def test_aes256_iv_reaches_parameter_spec(self, ft2_build, tmp_path):
        log = str(tmp_path / "aes.log")
        e = encrypt("m2-aes", PW, ["algorithm=" + AES, RANDOM_IV], sysprops=_props(log),
                    classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory %s default" % AES in calls, calls
        assert "createPBEParameterSpec salt=16 iterations=1000 iv=16" in calls, calls
        d = decrypt(e.stdout.strip(), PW, ["algorithm=" + AES, RANDOM_IV])
        assert ok(d) and d.stdout.strip() == "m2-aes", d.stderr

    def test_legacy_fallback_routes_through_spi(self, ft2_build, tmp_path):
        log = str(tmp_path / "legacy.log")
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"],
                    sysprops=_props(log, {PROP_PREFIX + "algorithm": "PBEWithMD5AndTripleDES",
                                          PROP_PREFIX + "legacy": "PBEWithMD5AndDES"}),
                    classpath=ft2_build["cp"])
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr
        calls = _pbe_calls(log)
        assert "getSecretKeyFactory PBEWithMD5AndTripleDES default" in calls, calls
        assert "getSecretKeyFactory PBEWithMD5AndDES default" in calls, calls
        assert calls.index("getSecretKeyFactory PBEWithMD5AndTripleDES default") < \
            calls.index("getSecretKeyFactory PBEWithMD5AndDES default"), calls

    def test_fixed_salt_round_trip_with_provider(self, ft2_build, tmp_path):
        log = str(tmp_path / "zero.log")
        e = encrypt("m2-zero", PW, [ZERO_SALT], sysprops=_props(log), classpath=ft2_build["cp"])
        ref = encrypt("m2-zero", PW, [ZERO_SALT])
        assert ok(e) and e.stdout.strip() == ref.stdout.strip(), e.stderr
        assert "getSecretKeyFactory PBEWithMD5AndDES default" in _pbe_calls(log)


class TestRefusingProvider:

    def test_refusing_provider_blocks_encrypt(self, ft2_build):
        e = encrypt("m2-refuse", PW, sysprops={PROP: "ftrun2.FtRefusingCipherProvider"},
                    classpath=ft2_build["cp"])
        assert e.stdout.strip() == ""
        assert "ftrun2 refused cipher PBEWithMD5AndDES" in e.stderr

    def test_refusing_provider_blocks_decrypt(self, ft2_build):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops={PROP: "ftrun2.FtRefusingCipherProvider"},
                    classpath=ft2_build["cp"])
        assert d.stdout.strip() != g["plaintext"]
        assert "ftrun2 refused cipher PBEWithMD5AndDES" in d.stderr

    def test_without_provider_property_jca_is_used(self, ft2_build, tmp_path):
        log = str(tmp_path / "none.log")
        e = encrypt("m2-jca", PW, sysprops={"ftrun2.log": log}, classpath=ft2_build["cp"])
        assert ok(e), e.stderr
        assert read_log(log) == []
