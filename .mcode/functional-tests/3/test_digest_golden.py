"""Digest output with a fixed salt is unchanged from the pre-refactor code:
golden vectors (generated from the UNMODIFIED jasypt) replayed through the real
JasyptStringDigestCLI (fixed salt via ftrun3.FtGoldenSaltGenerator), the util
Digester and the password encryptors (harness)."""
import base64
import concurrent.futures

import pytest

from m3cli import GOLDEN_SALT, b64d, digest_cli, harness, load_tsv, oracle

SPEC = {
    "BasicPasswordEncryptor": "Basic",
    "StrongPasswordEncryptor": "Strong",
    "ConfigurablePasswordEncryptor": "Configurable",
    "ConfigurablePasswordEncryptor:SHA-1": "Configurable:SHA-1",
    "ConfigurablePasswordEncryptor:plainDigest": "Configurable:plainDigest",
    "ConfigurablePasswordEncryptor:SHA-256:hexadecimal": "Configurable:SHA-256:hexadecimal",
    "RFC2307MD5PasswordEncryptor": "RFC2307MD5",
    "RFC2307SMD5PasswordEncryptor": "RFC2307SMD5",
    "RFC2307SHAPasswordEncryptor": "RFC2307SHA",
    "RFC2307SSHAPasswordEncryptor": "RFC2307SSHA",
}


def _stratified_string_vectors():
    """One vector per (algorithm, iterations, saltSize, fixedMode, invertMsg,
    invertResult) combination (216 of the 1296), rotating outputType and
    plaintext; non-empty plaintexts only (the CLI requires a non-empty input)."""
    seen = {}
    for v in load_tsv("digest-string.tsv"):
        if not v["plaintextB64"]:
            continue
        key = (v["algorithm"], v["iterations"], v["saltSize"], v["fixedMode"],
               v["invertMsg"], v["invertResult"])
        seen.setdefault(key, []).append(v)
    picked = []
    for i, key in enumerate(sorted(seen)):
        cands = seen[key]
        picked.append(cands[i % len(cands)])
    return picked


def _cli_for_vector(cp, v):
    plaintext = b64d(v["plaintextB64"]).decode("utf-8")
    args = [GOLDEN_SALT, "algorithm=" + v["algorithm"], "iterations=" + v["iterations"],
            "saltSizeBytes=" + v["saltSize"],
            "invertPositionOfSaltInMessageBeforeDigesting=" + v["invertMsg"],
            "invertPositionOfPlainSaltInEncryptionResults=" + v["invertResult"],
            "stringOutputType=" + v["outputType"]]
    props = {"ftrun3.saltB64": v["saltB64"],
             "ftrun3.saltIncluded": "true" if v["fixedMode"] == "included" else "false"}
    r = digest_cli(plaintext, args, sysprops=props, classpath=cp, record=False)
    return v, r


def test_golden_string_digests_via_cli(ft3):
    vectors = _stratified_string_vectors()
    assert len(vectors) == 216
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda v: _cli_for_vector(ft3["cp"], v), vectors))
    mismatches = []
    for v, r in results:
        if r.returncode != 0 or r.stderr.strip() or r.stdout.strip() != v["digest"]:
            mismatches.append("%s: expected %s got %r err=%r" % (
                v["id"], v["digest"], r.stdout.strip(), r.stderr.strip()[:200]))
    # evidence summary for the results file
    from m3cli import last_invocation
    v, r = results[-1]
    last_invocation.clear()
    last_invocation.update({"command": "JasyptStringDigestCLI", "args": "%d golden vectors" % len(vectors),
                            "exit_code": 0 if not mismatches else 1,
                            "stdout": "%d/%d golden digest-string vectors matched; last %s -> %s" % (
                                len(vectors) - len(mismatches), len(vectors), v["id"], r.stdout.strip()),
                            "stderr": "\n".join(mismatches[:10])})
    assert not mismatches, "\n".join(mismatches[:20])


def test_golden_util_digester_vectors(ft3):
    rows = load_tsv("util-digester.tsv")
    assert len(rows) == 15
    bad = []
    for v in rows:
        alg = v.get("algorithm", "default")
        r = harness(ft3["cp"], "plain-digest", "default" if alg in ("default", "") else alg,
                    v["messageB64"] if "messageB64" in v else v["plaintextB64"])
        if r.returncode != 0 or r.stdout.strip() != v["digestB64"]:
            bad.append("%s: expected %s got %r %r" % (v["id"], v["digestB64"], r.stdout.strip(), r.stderr))
    assert not bad, "\n".join(bad)


def _pw_rows():
    return [v for v in load_tsv("util-random.tsv") if v["kind"] == "password"]


@pytest.mark.parametrize("cls", sorted(SPEC))
def test_golden_password_hashes_still_verify(ft3, cls):
    rows = [v for v in _pw_rows() if v["class"] == cls]
    assert len(rows) == 3
    spec = SPEC[cls]
    for v in rows:
        pw = v["plaintextB64"] or ""
        r = harness(ft3["cp"], "pw-check", spec, pw, v["ciphertext"])
        assert r.returncode == 0 and r.stdout.strip() == "true", (v["id"], r.stdout, r.stderr)
        w = harness(ft3["cp"], "pw-check", spec, v["wrongB64"], v["ciphertext"])
        assert w.returncode == 0 and w.stdout.strip() == "false", (v["id"], w.stdout, w.stderr)
        if v["deterministic"] == "true":
            e = harness(ft3["cp"], "pw-encrypt", spec, pw)
            assert e.stdout.strip() == v["ciphertext"], (v["id"], e.stdout, e.stderr)


def test_rfc2307_sha_matches_oracle(ft3):
    r = harness(ft3["cp"], "pw-encrypt", "RFC2307SHA", base64.b64encode(b"jasypt").decode())
    assert r.returncode == 0
    assert r.stdout.strip() == "{SHA}" + base64.b64encode(oracle("SHA-1", b"jasypt", b"", 1)).decode()
