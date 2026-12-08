"""Shared helpers for milestone 4 functional tests (final crypto-agility
milestone: PBE legacy fallback with per-entry IV generator, Spring XML
namespace profile/crypto-provider attributes, Spring Security / Acegi
fallback profiles, provider discovery, unchanged CLI defaults).

Runnable surface:
  * the CLI main classes in the built core jar jasypt/target/jasypt-<version>.jar
    (what jasypt-dist/bin/{encrypt,decrypt,digest,listAlgorithms}.sh run);
  * the Spring / Spring Security / Acegi integration modules have no CLI: they
    are driven through small harness main classes (java/) that load a REAL
    Spring XML application context (FtSpringHarness) or instantiate the
    password encoders (FtSecurityHarness), run with the module jar built in
    <module>/target plus the module's Maven dependencies from the local
    Maven repository.

The legacy jasypt CLIs report operational errors on stderr as
"ERROR: <message>" and still exit 0; only argument/usage errors exit 1.
The harnesses print "EXCEPTION <class>: <message>" on stderr and exit 3.
"""
import base64
import hashlib
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
VERSION = os.environ.get("JASYPT_VERSION", "1.9.4-SNAPSHOT")
CORE_JAR = os.path.join(REPO, "jasypt", "target", "jasypt-%s.jar" % VERSION)
GOLDEN_DIR = os.path.join(REPO, "jasypt", "src", "test", "resources", "golden")
SETTINGS = os.path.join(REPO, "build-support", "maven-settings.xml")
JAVA_HOME = os.environ.get("JAVA_HOME", "/opt/temurin-8")
JAVA = os.path.join(JAVA_HOME, "bin", "java")
JAVAC = os.path.join(JAVA_HOME, "bin", "javac")
JAR = os.path.join(JAVA_HOME, "bin", "jar")

CLI_PKG = "org.jasypt.intf.cli."
ENCRYPT = CLI_PKG + "JasyptPBEStringEncryptionCLI"
DECRYPT = CLI_PKG + "JasyptPBEStringDecryptionCLI"
DIGEST = CLI_PKG + "JasyptStringDigestCLI"
LIST_ALGOS = CLI_PKG + "AlgorithmRegistryCLI"
SPRING_HARNESS = "ftrun4spring.FtSpringHarness"
SECURITY_HARNESS = "ftrun4.FtSecurityHarness"
RECORDING = "ftrun4.FtRecordingProvider"
BC_PROVIDER = "ftrun4.FtBouncyCastleProvider"

PBE_DEFAULT = "jasypt.crypto.pbe.default."
AES = "PBEWithHMACSHA512AndAES_256"
DES = "PBEWithMD5AndDES"
TDES = "PBEWithMD5AndTripleDES"
RANDOM_IV = "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator"
# Rotation of pbe.default from PBEWithMD5AndDES/no IV to AES-256/random IV
ROTATION = {PBE_DEFAULT + "algorithm": AES, PBE_DEFAULT + "ivGenerator": "random"}

RESULTS_FILE = os.environ.get(
    "FT_RAW_RESULTS", os.path.join(tempfile.gettempdir(), "ftrun_jasypt_m4_results.jsonl"))

last_invocation = {}

HASHES = {"MD5": hashlib.md5, "SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256,
          "SHA-512": hashlib.sha512}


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
                + [os.path.basename(a) if a.endswith(".xml") else a for a in args]),
            "exit_code": proc.returncode,
            "stdout": out,
            "stderr": err,
        })
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def encrypt(inp, password, extra=None, **kw):
    return run_java(ENCRYPT, ["verbose=false", "input=" + inp, "password=" + password]
                    + list(extra or []), **kw)


def decrypt(inp, password, extra=None, **kw):
    return run_java(DECRYPT, ["verbose=false", "input=" + inp, "password=" + password]
                    + list(extra or []), **kw)


def digest_cli(inp, extra=None, **kw):
    return run_java(DIGEST, ["verbose=false", "input=" + inp] + list(extra or []), **kw)


def ok(r):
    return r.returncode == 0 and r.stderr.strip() == "" and r.stdout.strip() != ""


def oracle_digest(alg, msg, salt, iterations):
    h = HASHES[alg]
    d = h(salt + msg.encode("utf-8")).digest()
    for _ in range(iterations - 1):
        d = h(d).digest()
    return d


def verify_salted_b64(output, alg, msg, salt_size, iterations):
    """Independent oracle for the (unchanged) jasypt digest format:
    base64(salt || H^iterations(salt || msg))."""
    raw = base64.b64decode(output)
    salt, dig = raw[:salt_size], raw[salt_size:]
    return len(dig) == HASHES[alg]().digest_size and dig == oracle_digest(alg, msg, salt, iterations)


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
    """Fixed ciphertext written by the UNMODIFIED (baseline) code."""
    for v in load_tsv("util-random.tsv"):
        if v["id"] == row_id:
            return {
                "ciphertext": v["ciphertext"],
                "password": base64.b64decode(v["passwordB64"]).decode("utf-8"),
                "plaintext": base64.b64decode(v["plaintextB64"]).decode("utf-8"),
            }
    raise KeyError(row_id)


def golden_des():
    # default StandardPBEStringEncryptor: PBEWithMD5AndDES, 1000 it., random salt, no IV
    return golden("util-pbe-string-default-StandardPBEStringEncryptor-p2")


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [l.strip() for l in f if l.strip()]


SPRING_XML_HEAD = """<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:encryption="http://www.jasypt.org/schema/encryption"
    xsi:schemaLocation="http://www.springframework.org/schema/beans http://www.springframework.org/schema/beans/spring-beans.xsd
        http://www.jasypt.org/schema/encryption
        http://www.jasypt.org/schema/encryption/jasypt-%(module)s-encryption-1.xsd">
"""


def spring_xml(path, module, body):
    """Write a Spring context file using the (unchanged) namespace URI and the
    module's (unchanged) schema location."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(SPRING_XML_HEAD % {"module": module} + body + "\n</beans>\n")
    return path


def provider_bean(bean_id, marker):
    return ('<bean id="%s" class="ftrun4.FtRecordingProvider"><property name="marker" value="%s"/></bean>'
            % (bean_id, marker))


def parse_ops(stdout):
    """'op bean => result' lines of FtSpringHarness -> {(op, bean): result}"""
    res = {}
    for line in stdout.splitlines():
        if " => " in line:
            left, right = line.split(" => ", 1)
            op, bean = left.split(" ", 1)
            res[(op, bean)] = right
    return res


def kv(stdout):
    res = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k] = v
    return res
