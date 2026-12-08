"""Legacy fallback for digest/password matches(): with a non-empty `legacy`
list, matches()/checkPassword() accept digests produced under the old
configuration; digest() always uses the primary; wrong input -> no match;
empty legacy list -> old digests no longer match the rotated primary."""
import base64

from m3cli import b64d, b64t, digest_cli, harness, load_tsv, ok, verify_salted_b64

DD = "jasypt.crypto.digest.default."
PB = "jasypt.crypto.password.basic."
PS = "jasypt.crypto.password.strong."
ROTATED = {DD + "algorithm": "SHA-256", DD + "legacy": "MD5"}


def old_md5_digest(msg):
    r = digest_cli(msg)                       # unmodified defaults: MD5/1000/8/base64
    assert ok(r), r.stderr
    return r.stdout.strip()


def golden_basic():
    return [v for v in load_tsv("util-random.tsv")
            if v["kind"] == "password" and v["class"] == "BasicPasswordEncryptor"]


class TestDigestDefaultLegacy:

    def test_old_md5_digest_matches_after_rotation(self, ft3):
        old = old_md5_digest("ftrun3-legacy")
        r = harness(ft3["cp"], "str-matches", b64t("ftrun3-legacy"), old, sysprops=ROTATED)
        assert r.returncode == 0 and r.stdout.strip() == "true", r.stderr

    def test_wrong_input_no_match_with_legacy(self, ft3):
        old = old_md5_digest("ftrun3-legacy")
        r = harness(ft3["cp"], "str-matches", b64t("ftrun3-WRONG"), old, sysprops=ROTATED)
        assert r.returncode == 0 and r.stdout.strip() == "false", r.stderr

    def test_without_legacy_old_digest_rejected(self, ft3):
        old = old_md5_digest("ftrun3-legacy")
        # Empty legacy list: behaviour and exceptions unchanged from the baseline,
        # where a too-short digest (24-byte MD5 output vs 32-byte SHA-256) makes
        # matches() throw EncryptionOperationNotPossibleException.
        r = harness(ft3["cp"], "str-matches", b64t("ftrun3-legacy"), old,
                    sysprops={DD + "algorithm": "SHA-256"})
        assert r.returncode == 3 and r.stdout.strip() == "", r.stdout
        assert "EncryptionOperationNotPossibleException" in r.stderr, r.stderr

    def test_digest_uses_primary_with_legacy_cli(self):
        r = digest_cli("ftrun3-primary", sysprops=ROTATED)
        assert ok(r), r.stderr
        assert len(base64.b64decode(r.stdout.strip())) == 8 + 32
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "ftrun3-primary")

    def test_new_primary_digest_matches(self, ft3):
        r = digest_cli("ftrun3-primary", sysprops=ROTATED)
        m = harness(ft3["cp"], "str-matches", b64t("ftrun3-primary"), r.stdout.strip(), sysprops=ROTATED)
        assert m.stdout.strip() == "true", m.stderr

    def test_legacy_via_env_and_pooled(self, ft3):
        old = old_md5_digest("ftrun3-pooled")
        env = {"JASYPT_CRYPTO_DIGEST_DEFAULT_ALGORITHM": "SHA-512",
               "JASYPT_CRYPTO_DIGEST_DEFAULT_LEGACY": "SHA-1,MD5"}
        r = harness(ft3["cp"], "pooled-matches", b64t("ftrun3-pooled"), old, env_extra=env)
        assert r.returncode == 0 and r.stdout.strip() == "true", r.stderr
        w = harness(ft3["cp"], "pooled-matches", b64t("ftrun3-nope"), old, env_extra=env)
        assert w.stdout.strip() == "false", w.stderr

    def test_legacy_entry_with_iterations(self, ft3):
        # digest produced with MD5 and 5 iterations; primary rotated to SHA-256/1000
        old = digest_cli("ftrun3-it", ["iterations=5"]).stdout.strip()
        props = {DD + "algorithm": "SHA-256", DD + "legacy": "MD5:5"}
        r = harness(ft3["cp"], "str-matches", b64t("ftrun3-it"), old, sysprops=props)
        assert r.stdout.strip() == "true", r.stderr
        props_wrong_iter = {DD + "algorithm": "SHA-256", DD + "legacy": "MD5:6"}
        w = harness(ft3["cp"], "str-matches", b64t("ftrun3-it"), old, sysprops=props_wrong_iter)
        assert w.stdout.strip() == "false", w.stderr

    def test_invalid_legacy_entry_rejected(self, ft3):
        r = harness(ft3["cp"], "str-matches", b64t("x"), "AAAA",
                    sysprops={DD + "legacy": "MD5:abc"})
        assert r.returncode == 3
        assert "non-numeric iteration count" in r.stderr, r.stderr


class TestPasswordLegacy:

    def test_basic_rotated_golden_hashes_still_verify(self, ft3, tmp_path):
        cfg = tmp_path / "ftrun3-crypto.properties"
        cfg.write_text(PB + "algorithm=SHA-256\n" + PB + "legacy=MD5\n")
        for v in golden_basic():
            r = harness(ft3["cp"], "pw-check", "Basic", v["plaintextB64"], v["ciphertext"],
                        sysprops={"jasypt.crypto.config": str(cfg)})
            assert r.returncode == 0 and r.stdout.strip() == "true", (v["id"], r.stdout, r.stderr)
            w = harness(ft3["cp"], "pw-check", "Basic", v["wrongB64"], v["ciphertext"],
                        sysprops={"jasypt.crypto.config": str(cfg)})
            assert w.stdout.strip() == "false", (v["id"], w.stdout, w.stderr)

    def test_basic_rotated_encrypt_uses_primary(self, ft3):
        r = harness(ft3["cp"], "pw-encrypt", "Basic", b64t("pw"),
                    sysprops={PB + "algorithm": "SHA-256", PB + "legacy": "MD5"})
        assert ok(r), r.stderr
        assert verify_salted_b64(r.stdout.strip(), "SHA-256", "pw")

    def test_basic_rotated_without_legacy_rejects_golden(self, ft3):
        v = golden_basic()[1]
        # Empty legacy list: behaviour and exceptions unchanged from the baseline,
        # where a too-short digest (24-byte MD5 output vs 32-byte SHA-256) makes
        # matches() throw EncryptionOperationNotPossibleException.
        r = harness(ft3["cp"], "pw-check", "Basic", v["plaintextB64"], v["ciphertext"],
                    sysprops={PB + "algorithm": "SHA-256"})
        assert r.returncode == 3 and r.stdout.strip() == "", r.stdout
        assert "EncryptionOperationNotPossibleException" in r.stderr, r.stderr

    def test_strong_rotated_with_legacy_iterations(self, ft3):
        v = [x for x in load_tsv("util-random.tsv") if x["kind"] == "password"
             and x["class"] == "StrongPasswordEncryptor"][1]
        props = {PS + "algorithm": "SHA-512", PS + "legacy": "SHA-256:100000"}
        r = harness(ft3["cp"], "pw-check", "Strong", v["plaintextB64"], v["ciphertext"], sysprops=props)
        assert r.returncode == 0 and r.stdout.strip() == "true", r.stderr
        w = harness(ft3["cp"], "pw-check", "Strong", v["wrongB64"], v["ciphertext"], sysprops=props)
        assert w.stdout.strip() == "false", w.stderr
        assert b64d(v["plaintextB64"]).decode() == "jasypt"
