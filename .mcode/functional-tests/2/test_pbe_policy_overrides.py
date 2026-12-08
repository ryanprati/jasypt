"""pbe.default profile overrides observed through the PBE CLIs.

Precedence: explicit CLI arg > sysprop jasypt.crypto.pbe.default.<key>
> env JASYPT_CRYPTO_PBE_DEFAULT_<KEY> > jasypt-crypto.properties
(-Djasypt.crypto.config=<path> or classpath) > built-in.

Assertions are deterministic: encryption uses ZeroSaltGenerator so the output
for a given (algorithm, iterations, password, plaintext) is fixed and can be
compared byte-for-byte with an explicit-argument encryption.
"""
import base64
import os

from m2cli import (AES, CORE_JAR, ENV_PREFIX, PROP_PREFIX, ZERO_SALT, decrypt, encrypt,
                   golden_aes, golden_des, ok)

PT = "m2-policy"
PW = "ftrun2-pw"
# Zero-salt comparisons use PBEWithSHA1AndDESede: SunJCE rejects an all-zero
# salt for PBEWithMD5AndTripleDES (identical salt halves) - same in the original code.
TDES = "PBEWithSHA1AndDESede"
MD5TDES = "PBEWithMD5AndTripleDES"


def _zero(extra=None, **kw):
    return encrypt(PT, PW, [ZERO_SALT] + list(extra or []), **kw)


def _reference(alg=None, iterations=None):
    extra = []
    if alg:
        extra.append("algorithm=" + alg)
    if iterations:
        extra.append("keyObtentionIterations=%d" % iterations)
    r = _zero(extra)
    assert ok(r), r.stderr
    return r.stdout.strip()


def _cfg(tmp, lines, name="ftrun2-jasypt-crypto.properties"):
    p = tmp / name
    p.write_text("# ftrun2\n" + "".join("%s\n" % l for l in lines))
    return str(p)


class TestSysPropOverride:

    def test_sysprop_algorithm_changes_default(self):
        r = _zero(sysprops={PROP_PREFIX + "algorithm": TDES})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg=TDES)
        assert r.stdout.strip() != _reference()

    def test_sysprop_algorithm_round_trip(self):
        TDES = MD5TDES
        props = {PROP_PREFIX + "algorithm": TDES}
        e = encrypt(PT, PW, sysprops=props)
        assert ok(e), e.stderr
        d = decrypt(e.stdout.strip(), PW, sysprops=props)
        assert ok(d) and d.stdout.strip() == PT, d.stderr
        d2 = decrypt(e.stdout.strip(), PW, ["algorithm=" + TDES])
        assert ok(d2) and d2.stdout.strip() == PT, d2.stderr

    def test_sysprop_iterations_changes_default(self):
        r = _zero(sysprops={PROP_PREFIX + "iterations": "5000"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(iterations=5000)
        assert r.stdout.strip() != _reference()

    def test_explicit_cli_algorithm_beats_sysprop(self):
        r = _zero(["algorithm=PBEWithMD5AndDES"], sysprops={PROP_PREFIX + "algorithm": TDES})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg="PBEWithMD5AndDES")

    def test_explicit_cli_iterations_beat_sysprop(self):
        r = _zero(["keyObtentionIterations=1000"], sysprops={PROP_PREFIX + "iterations": "5000"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(iterations=1000)

    def test_sysprop_invalid_iterations_rejected(self):
        r = encrypt(PT, PW, sysprops={PROP_PREFIX + "iterations": "abc"})
        assert r.stdout.strip() == ""
        assert ('ERROR: Invalid value "abc" for key "iterations" of crypto policy profile '
                '"pbe.default" (from system property "jasypt.crypto.pbe.default.iterations"): '
                'value is not an integer number') in r.stderr

    def test_sysprop_unknown_algorithm_fails(self):
        r = encrypt(PT, PW, sysprops={PROP_PREFIX + "algorithm": "FTRUN2-NOPE"})
        assert r.stdout.strip() == ""
        assert "FTRUN2-NOPE SecretKeyFactory not available" in r.stderr

    def test_rotated_default_cannot_read_des_without_legacy(self):
        g = golden_des()
        d = decrypt(g["ciphertext"], g["password"], sysprops={PROP_PREFIX + "algorithm": MD5TDES})
        assert d.stdout.strip() != g["plaintext"]
        assert "ERROR: Operation not possible (Bad input or parameters)" in d.stderr

    def test_sysprop_salt_size_for_stream_cipher(self):
        rc4 = ["algorithm=PBEWithSHA1AndRC4_128"]
        base = encrypt("abcd", PW, rc4)
        big = encrypt("abcd", PW, rc4, sysprops={PROP_PREFIX + "saltSizeBytes": "16"})
        assert ok(base) and ok(big), base.stderr + big.stderr
        assert len(base64.b64decode(base.stdout.strip())) == 8 + 4
        assert len(base64.b64decode(big.stdout.strip())) == 16 + 4
        d = decrypt(big.stdout.strip(), PW, rc4, sysprops={PROP_PREFIX + "saltSizeBytes": "16"})
        assert ok(d) and d.stdout.strip() == "abcd", d.stderr

    def test_sysprop_iv_generator_random_enables_aes_iv(self):
        """ivGenerator=random in pbe.default supplies a RandomIvGenerator when the CLI
        has no ivGeneratorClassName: AES256 golden ciphertext (salt+IV) decrypts and
        a fresh encryption carries a 16-byte IV."""
        props = {PROP_PREFIX + "algorithm": AES, PROP_PREFIX + "ivGenerator": "random"}
        g = golden_aes()
        d = decrypt(g["ciphertext"], g["password"], sysprops=props)
        assert ok(d) and d.stdout.strip() == g["plaintext"], d.stderr
        e = encrypt("m2-aes", PW, sysprops=props)
        assert ok(e), e.stderr
        assert len(base64.b64decode(e.stdout.strip())) == 48
        d2 = decrypt(e.stdout.strip(), PW, sysprops=props)
        assert ok(d2) and d2.stdout.strip() == "m2-aes", d2.stderr

    def test_sysprop_invalid_iv_generator_rejected(self):
        r = encrypt(PT, PW, sysprops={PROP_PREFIX + "ivGenerator": "ftrun2-bogus"})
        assert r.stdout.strip() == ""
        assert 'for key "ivGenerator" of crypto policy profile "pbe.default"' in r.stderr


class TestEnvOverride:

    def test_env_algorithm_changes_default(self):
        r = _zero(env_extra={ENV_PREFIX + "ALGORITHM": TDES})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg=TDES)

    def test_env_iterations_changes_default(self):
        r = _zero(env_extra={ENV_PREFIX + "ITERATIONS": "2500"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(iterations=2500)

    def test_explicit_cli_algorithm_beats_env(self):
        r = _zero(["algorithm=PBEWithMD5AndDES"], env_extra={ENV_PREFIX + "ALGORITHM": TDES})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg="PBEWithMD5AndDES")

    def test_pbe_sysprop_beats_env(self):
        r = _zero(sysprops={PROP_PREFIX + "iterations": "5000"},
                  env_extra={ENV_PREFIX + "ITERATIONS": "2500"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(iterations=5000)


class TestConfigFileOverride:

    def test_config_file_algorithm_and_iterations(self, tmp_path):
        cfg = _cfg(tmp_path, [PROP_PREFIX + "algorithm=" + TDES, PROP_PREFIX + "iterations=3000"])
        r = _zero(sysprops={"jasypt.crypto.config": cfg})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg=TDES, iterations=3000)

    def test_pbe_env_beats_config_file(self, tmp_path):
        cfg = _cfg(tmp_path, [PROP_PREFIX + "iterations=3000"])
        r = _zero(sysprops={"jasypt.crypto.config": cfg}, env_extra={ENV_PREFIX + "ITERATIONS": "2500"})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(iterations=2500)

    def test_explicit_cli_beats_config_file(self, tmp_path):
        cfg = _cfg(tmp_path, [PROP_PREFIX + "algorithm=" + TDES, PROP_PREFIX + "iterations=3000"])
        r = _zero(["algorithm=PBEWithMD5AndDES", "keyObtentionIterations=1000"],
                  sysprops={"jasypt.crypto.config": cfg})
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference()

    def test_pbe_classpath_config_resource(self, tmp_path):
        d = tmp_path / "cpdir"
        d.mkdir()
        _cfg(d, [PROP_PREFIX + "algorithm=" + TDES], name="jasypt-crypto.properties")
        r = _zero(classpath=CORE_JAR + os.pathsep + str(d))
        assert ok(r), r.stderr
        assert r.stdout.strip() == _reference(alg=TDES)

    def test_missing_config_file_fails(self, tmp_path):
        r = encrypt(PT, PW, sysprops={"jasypt.crypto.config": str(tmp_path / "ftrun2-missing.properties")})
        assert r.stdout.strip() == ""
        assert "ERROR:" in r.stderr and "ftrun2-missing.properties" in r.stderr
