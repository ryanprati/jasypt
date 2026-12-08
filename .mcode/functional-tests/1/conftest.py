"""Shared helpers for milestone 1 functional tests (jasypt CLI + crypto SPI).

The runnable surface is the CLI main classes in the built core jar
jasypt/target/jasypt-<version>.jar (the same classes jasypt-dist/bin/*.sh wrap).
Note: the legacy jasypt CLIs report operational errors on stderr as
"ERROR: <message>" and still exit 0; only argument/usage errors exit 1.
"""
import base64
import json
import os
import shutil
import subprocess
import tempfile

import pytest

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
DIGEST = CLI_PKG + "JasyptStringDigestCLI"
LIST_ALGOS = CLI_PKG + "AlgorithmRegistryCLI"

RESULTS_FILE = os.environ.get(
    "FT_RAW_RESULTS", os.path.join(tempfile.gettempdir(), "ftrun_jasypt_m1_results.jsonl"))

_last_invocation = {}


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
    _last_invocation.clear()
    _last_invocation.update({
        "command": main_class.rsplit(".", 1)[-1],
        "args": " ".join(
            ["-D%s=%s" % (k, v) for k, v in (sysprops or {}).items()]
            + (["ENV:%s=%s" % (k, v) for k, v in (env_extra or {}).items()])
            + list(args)),
        "exit_code": proc.returncode,
        "stdout": out,
        "stderr": err,
    })
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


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


@pytest.fixture(scope="session", autouse=True)
def core_jar_present():
    assert os.path.isfile(CORE_JAR), "core jar not built: %s (run lifecycle build)" % CORE_JAR
    if os.path.exists(RESULTS_FILE):
        os.remove(RESULTS_FILE)


@pytest.fixture(scope="session")
def ft_build():
    """Compile the test CryptoProvider classes + oracle; build a ServiceLoader jar.

    Everything is created in a temp dir (namespaced ftrun_) and removed on teardown.
    """
    work = tempfile.mkdtemp(prefix="ftrun_jasypt_")
    classes = os.path.join(work, "classes")
    os.makedirs(classes)
    src_dir = os.path.join(HERE, "java", "ftrun")
    sources = [os.path.join(src_dir, f) for f in sorted(os.listdir(src_dir)) if f.endswith(".java")]
    subprocess.run([JAVAC, "-source", "1.6", "-target", "1.6", "-nowarn", "-cp", CORE_JAR,
                    "-d", classes] + sources, check=True, capture_output=True)
    # plain classes jar (no services file): provider selectable only via sysprop
    plain_jar = os.path.join(work, "ftrun-providers.jar")
    subprocess.run([JAR, "cf", plain_jar, "-C", classes, "ftrun"], check=True, capture_output=True)
    # ServiceLoader jar: only FtServiceLoadedCryptoProvider registered
    svc_root = os.path.join(work, "svc")
    shutil.copytree(classes, svc_root)
    meta = os.path.join(svc_root, "META-INF", "services")
    os.makedirs(meta)
    with open(os.path.join(meta, "org.jasypt.crypto.CryptoProvider"), "w") as f:
        f.write("# ftrun test provider\nftrun.FtServiceLoadedCryptoProvider\n")
    svc_jar = os.path.join(work, "ftrun-serviceloader.jar")
    subprocess.run([JAR, "cf", svc_jar, "-C", svc_root, "."], check=True, capture_output=True)
    # broken ServiceLoader jar: names a class that does not exist
    bad_root = os.path.join(work, "badsvc")
    os.makedirs(os.path.join(bad_root, "META-INF", "services"))
    with open(os.path.join(bad_root, "META-INF", "services", "org.jasypt.crypto.CryptoProvider"), "w") as f:
        f.write("ftrun.DoesNotExistProvider\n")
    bad_jar = os.path.join(work, "ftrun-badservice.jar")
    subprocess.run([JAR, "cf", bad_jar, "-C", bad_root, "."], check=True, capture_output=True)
    yield {
        "work": work,
        "classes": classes,
        "plain_jar": plain_jar,
        "svc_jar": svc_jar,
        "bad_svc_jar": bad_jar,
    }
    shutil.rmtree(work, ignore_errors=True)


@pytest.fixture
def tmp_ft(tmp_path):
    return tmp_path


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.failed):
        rec = dict(_last_invocation)
        rec["test"] = item.name
        rec["outcome"] = rep.outcome
        rec["duration_ms"] = round(rep.duration * 1000, 1)
        rec["error"] = (str(rep.longrepr)[-1500:] if rep.failed else "")
        with open(RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        _last_invocation.clear()
