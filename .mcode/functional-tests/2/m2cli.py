"""Shared helpers for milestone 2 functional tests (PBE path through CryptoProvider).

Runnable surface: the CLI main classes in jasypt/target/jasypt-<version>.jar.
The legacy jasypt CLIs report operational errors on stderr as "ERROR: <message>"
and still exit 0; only argument/usage errors exit 1. Tests therefore assert on
stdout/stderr content as well as the exit code.

Determinism: decrypting with a wrong DES/3DES key passes the padding check
about 1/256 of the time. Negative tests therefore use FIXED ciphertexts (golden
vectors or ZeroSaltGenerator output) so the outcome is identical on every run,
and assert "output is not the plaintext" in addition to the error message.
"""
import base64
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
VERSION = os.environ.get("JASYPT_VERSION", "1.9.4-SNAPSHOT")
CORE_JAR = os.path.join(REPO, "jasypt", "target", "jasypt-%s.jar" % VERSION)
GOLDEN_DIR = os.path.join(REPO, "jasypt", "src", "test", "resources", "golden")
JAVA_HOME = os.environ.get("JAVA_HOME", "/opt/temurin-8")
JAVA = os.path.join(JAVA_HOME, "bin", "java")
JAVAC = os.path.join(JAVA_HOME, "bin", "javac")
JAR = os.path.join(JAVA_HOME, "bin", "jar")

CLI_PKG = "org.jasypt.intf.cli."
ENCRYPT = CLI_PKG + "JasyptPBEStringEncryptionCLI"
DECRYPT = CLI_PKG + "JasyptPBEStringDecryptionCLI"

ZERO_SALT = "saltGeneratorClassName=org.jasypt.salt.ZeroSaltGenerator"
RANDOM_IV = "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator"
AES = "PBEWITHHMACSHA512ANDAES_256"

PROP_PREFIX = "jasypt.crypto.pbe.default."
ENV_PREFIX = "JASYPT_CRYPTO_PBE_DEFAULT_"

RESULTS_FILE = os.environ.get(
    "FT_RAW_RESULTS", os.path.join(tempfile.gettempdir(), "ftrun_jasypt_m2_results.jsonl"))

last_invocation = {}


def clean_env(extra=None):
    """Environment without any inherited JASYPT_CRYPTO_* policy variables."""
    env = dict((k, v) for k, v in os.environ.items() if not k.startswith("JASYPT_CRYPTO_"))
    env["LC_ALL"] = "C.UTF-8"
    if extra:
        env.update(extra)
    return env


def run_cli(main_class, args, sysprops=None, env_extra=None, classpath=None, timeout=120):
    """Run a jasypt CLI main class; returns CompletedProcess with text output."""
    cmd = [JAVA, "-Dfile.encoding=UTF-8"]
    for k, v in (sysprops or {}).items():
        cmd.append("-D%s=%s" % (k, v))
    cmd += ["-classpath", classpath or CORE_JAR, main_class]
    cmd += list(args)
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=clean_env(env_extra))
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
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


def encrypt(plaintext, password, extra=None, **kw):
    return run_cli(ENCRYPT, ["verbose=false", "input=" + plaintext, "password=" + password]
                   + list(extra or []), **kw)


def decrypt(ciphertext, password, extra=None, **kw):
    return run_cli(DECRYPT, ["verbose=false", "input=" + ciphertext, "password=" + password]
                   + list(extra or []), **kw)


def ok(r):
    """CLI succeeded: exit 0, nothing on stderr, non-empty stdout."""
    return r.returncode == 0 and r.stderr.strip() == "" and r.stdout.strip() != ""


def b64d(s):
    return base64.b64decode(s) if s else b""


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


def golden(row_id):
    for v in load_tsv("util-random.tsv"):
        if v["id"] == row_id:
            return {
                "ciphertext": v["ciphertext"],
                "password": b64d(v["passwordB64"]).decode("utf-8"),
                "wrong_password": b64d(v["wrongPasswordB64"]).decode("utf-8"),
                "plaintext": b64d(v["plaintextB64"]).decode("utf-8"),
            }
    raise KeyError(row_id)


# Fixed ciphertext written by the UNMODIFIED code with the default
# StandardPBEStringEncryptor (PBEWithMD5AndDES, 1000 iterations, random 8-byte salt).
def golden_des():
    return golden("util-pbe-string-default-StandardPBEStringEncryptor-p2")


# Fixed ciphertext written by the UNMODIFIED AES256TextEncryptor
# (PBEWithHMACSHA512AndAES_256, 1000 iterations, random salt + random 16-byte IV).
def golden_aes():
    return golden("util-text-AES256TextEncryptor-p1")


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [l.strip() for l in f if l.strip()]
