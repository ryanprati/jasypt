"""Shared helpers for milestone 3 functional tests (digest / password hashing
through the CryptoProvider SPI and CryptoPolicy digest/password profiles).

Runnable surface:
  * the CLI main class org.jasypt.intf.cli.JasyptStringDigestCLI in the built
    core jar jasypt/target/jasypt-<version>.jar (what jasypt-dist/bin/digest.sh runs);
  * a tiny harness main class (java/ftrun3/FtDigestHarness.java) that calls
    the library API with no CLI of its own (util Digester, password
    encryptors, RFC2307 encryptors, StandardStringDigester.matches, pooled
    digesters, per-instance provider override).

The legacy jasypt CLIs report operational errors on stderr as "ERROR: <message>"
and still exit 0; only argument/usage errors exit 1. The harness prints
"EXCEPTION <class>: <message>" on stderr and exits 3.

Independent oracle: python hashlib reproduces the (unchanged) jasypt digest
algorithm: H(salt||msg) [or H(msg||salt) when inverted], then iterations-1
re-hashes; output = salt||digest when the salt generator includes the salt.
"""
import base64
import hashlib
import os
import subprocess
import tempfile
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
VERSION = os.environ.get("JASYPT_VERSION", "1.9.4-SNAPSHOT")
CORE_JAR = os.path.join(REPO, "jasypt", "target", "jasypt-%s.jar" % VERSION)
GOLDEN_DIR = os.path.join(REPO, "jasypt", "src", "test", "resources", "golden")
JAVA_HOME = os.environ.get("JAVA_HOME", "/opt/temurin-8")
JAVA = os.path.join(JAVA_HOME, "bin", "java")
JAVAC = os.path.join(JAVA_HOME, "bin", "javac")
JAR = os.path.join(JAVA_HOME, "bin", "jar")

DIGEST = "org.jasypt.intf.cli.JasyptStringDigestCLI"
HARNESS = "ftrun3.FtDigestHarness"
ZERO_SALT = "saltGeneratorClassName=org.jasypt.salt.ZeroSaltGenerator"
GOLDEN_SALT = "saltGeneratorClassName=ftrun3.FtGoldenSaltGenerator"
PROVIDER_PROP = "jasypt.crypto.provider"
RECORDING = "ftrun3.FtDigestRecordingProvider"
SWAP = "ftrun3.FtSha256SwapProvider"

RESULTS_FILE = os.environ.get(
    "FT_RAW_RESULTS", os.path.join(tempfile.gettempdir(), "ftrun_jasypt_m3_results.jsonl"))

last_invocation = {}

HASHES = {
    "MD5": hashlib.md5, "SHA-1": hashlib.sha1, "SHA": hashlib.sha1,
    "SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512,
}


def clean_env(extra=None):
    """Environment without any inherited JASYPT_CRYPTO_* policy variables."""
    env = dict((k, v) for k, v in os.environ.items() if not k.startswith("JASYPT_CRYPTO_"))
    env["LC_ALL"] = "C.UTF-8"
    if extra:
        env.update(extra)
    return env


def run_java(main_class, args, sysprops=None, env_extra=None, classpath=None, timeout=300,
             record=True):
    cmd = [JAVA, "-Dfile.encoding=UTF-8"]
    for k, v in (sysprops or {}).items():
        cmd.append("-D%s=%s" % (k, v))
    cmd += ["-classpath", classpath or CORE_JAR, main_class]
    cmd += list(args)
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=clean_env(env_extra))
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    if record:
        last_invocation.clear()
        last_invocation.update({
            "command": main_class.rsplit(".", 1)[-1],
            "args": " ".join(
                ["-D%s=%s" % (k, v) for k, v in (sysprops or {}).items()]
                + ["ENV:%s=%s" % (k, v) for k, v in (env_extra or {}).items()]
                + list(args)),
            "exit_code": proc.returncode,
            "stdout": out,
            "stderr": err,
        })
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def digest_cli(inp, extra=None, **kw):
    return run_java(DIGEST, ["verbose=false", "input=" + inp] + list(extra or []), **kw)


def harness(cp, *args, **kw):
    kw["classpath"] = cp
    return run_java(HARNESS, list(args), **kw)


def b64t(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def b64d(s):
    return base64.b64decode(s) if s else b""


def ok(r):
    return r.returncode == 0 and r.stderr.strip() == "" and r.stdout.strip() != ""


def oracle(alg, msg, salt=b"", iterations=1000, invert_msg=False):
    """Raw digest bytes as computed by the (unchanged) jasypt loop."""
    h = HASHES[alg]
    if isinstance(msg, str):
        msg = unicodedata.normalize("NFC", msg).encode("utf-8")
    data = (msg + salt) if invert_msg else (salt + msg)
    d = h(data).digest()
    for _ in range(iterations - 1):
        d = h(d).digest()
    return d


def verify_salted_b64(output, alg, msg, salt_size=8, iterations=1000):
    """Split salt||digest of a CLI/digester base64 output and recompute."""
    raw = base64.b64decode(output)
    salt, dig = raw[:salt_size], raw[salt_size:]
    return dig == oracle(alg, msg, salt, iterations)


def load_tsv(name):
    rows = []
    with open(os.path.join(GOLDEN_DIR, name), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            row = {}
            for field in line.split("\t"):
                k, v = field.split("=", 1)
                row[k] = v
            rows.append(row)
    return rows


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [l.strip() for l in f if l.strip()]
