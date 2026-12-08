"""Ciphertexts produced by the UNMODIFIED code (golden vectors) must still decrypt via the CLI.

Only vectors reachable from the CLI are replayed: the CLI uses the default
RandomSaltGenerator (salt read from the ciphertext prefix) and NoIvGenerator, so
deterministic vectors with fixedMode=included + ivB64=none + provider=default, and
random-salt util text vectors (Basic = PBEWithMD5AndDES, Strong =
PBEWithMD5AndTripleDES, StandardPBEStringEncryptor default) are used.
"""
from conftest import DECRYPT, b64d, load_tsv, run_cli


def _replay(vectors, extra_args_fn):
    failures = []
    for v in vectors:
        expected = b64d(v["plaintextB64"]).decode("utf-8")
        args = ["verbose=false", "input=" + v["ciphertext"],
                "password=" + b64d(v["passwordB64"]).decode("utf-8")] + extra_args_fn(v)
        r = run_cli(DECRYPT, args)
        got = r.stdout[:-1] if r.stdout.endswith("\n") else r.stdout
        if r.returncode != 0 or r.stderr.strip() or got != expected:
            failures.append((v["id"], r.returncode, got, r.stderr.strip()))
    return failures


def test_golden_pbe_included_salt_vectors_decrypt():
    vectors = [v for v in load_tsv("pbe.tsv")
               if v["encryptor"] == "string" and v["fixedMode"] == "included"
               and v["provider"] == "default" and v["ivB64"] == "none"
               and v["plaintextB64"] != ""]
    assert len(vectors) >= 48, len(vectors)
    failures = _replay(vectors, lambda v: [
        "algorithm=" + v["algorithm"], "keyObtentionIterations=" + v["iterations"],
        "stringOutputType=" + v["outputType"]])
    assert not failures, failures[:5]


def test_golden_util_text_vectors_decrypt():
    rows = load_tsv("util-random.tsv")
    alg = {"BasicTextEncryptor": "PBEWithMD5AndDES", "StrongTextEncryptor": "PBEWithMD5AndTripleDES"}
    vectors = [v for v in rows if v.get("kind") == "text" and v.get("class") in alg
               and v["plaintextB64"] != ""]
    assert len(vectors) == 6, len(vectors)
    failures = _replay(vectors, lambda v: ["algorithm=" + alg[v["class"]]])
    assert not failures, failures


def test_golden_pbe_string_default_vectors_decrypt():
    vectors = [v for v in load_tsv("util-random.tsv")
               if v.get("kind") == "pbe-string-default" and v["plaintextB64"] != ""]
    assert vectors
    failures = _replay(vectors, lambda v: [])
    assert not failures, failures


def test_golden_vector_wrong_password_rejected():
    v = [v for v in load_tsv("util-random.tsv")
         if v.get("kind") == "text" and v.get("class") == "BasicTextEncryptor"
         and v["plaintextB64"] != ""][0]
    r = run_cli(DECRYPT, ["verbose=false", "input=" + v["ciphertext"],
                          "password=" + b64d(v["wrongPasswordB64"]).decode("utf-8")])
    assert r.returncode == 0
    assert r.stdout.strip() != b64d(v["plaintextB64"]).decode("utf-8")
    assert "ERROR: Operation not possible" in r.stderr
