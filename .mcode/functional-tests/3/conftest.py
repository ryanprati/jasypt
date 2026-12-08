"""Fixtures for milestone 3 functional tests (run this directory on its own:
pytest .mcode/functional-tests/3/)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3cli  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def core_jar_present():
    assert os.path.isfile(m3cli.CORE_JAR), \
        "core jar not built: %s (run lifecycle build)" % m3cli.CORE_JAR
    if os.path.exists(m3cli.RESULTS_FILE):
        os.remove(m3cli.RESULTS_FILE)


@pytest.fixture(scope="session")
def ft3():
    """Compile the ftrun3 harness/providers/salt generator into temp jars
    (namespaced ftrun3_, removed on teardown).

    plain jar   : classes only (provider selectable via -Djasypt.crypto.provider)
    svc jar     : + META-INF/services/org.jasypt.crypto.CryptoProvider -> FtSha256SwapProvider
    """
    work = tempfile.mkdtemp(prefix="ftrun3_jasypt_")
    classes = os.path.join(work, "classes")
    os.makedirs(classes)
    src_dir = os.path.join(m3cli.HERE, "java", "ftrun3")
    sources = [os.path.join(src_dir, f) for f in sorted(os.listdir(src_dir)) if f.endswith(".java")]
    subprocess.run([m3cli.JAVAC, "-nowarn", "-cp", m3cli.CORE_JAR, "-d", classes] + sources,
                   check=True, capture_output=True)
    jar = os.path.join(work, "ftrun3.jar")
    subprocess.run([m3cli.JAR, "cf", jar, "-C", classes, "ftrun3"], check=True, capture_output=True)
    svc_root = os.path.join(work, "svc")
    shutil.copytree(classes, svc_root)
    meta = os.path.join(svc_root, "META-INF", "services")
    os.makedirs(meta)
    with open(os.path.join(meta, "org.jasypt.crypto.CryptoProvider"), "w") as f:
        f.write("ftrun3.FtSha256SwapProvider\n")
    svc_jar = os.path.join(work, "ftrun3-svc.jar")
    subprocess.run([m3cli.JAR, "cf", svc_jar, "-C", svc_root, "."], check=True, capture_output=True)
    yield {
        "work": work,
        "cp": m3cli.CORE_JAR + os.pathsep + jar,
        "svc_cp": m3cli.CORE_JAR + os.pathsep + svc_jar,
    }
    shutil.rmtree(work, ignore_errors=True)


@pytest.fixture
def log_path(tmp_path):
    return str(tmp_path / "ftrun3_provider.log")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.failed):
        rec = dict(m3cli.last_invocation)
        rec["test"] = item.name
        rec["file"] = os.path.basename(str(item.fspath))
        rec["outcome"] = rep.outcome
        rec["duration_ms"] = round(rep.duration * 1000, 1)
        rec["error"] = (str(rep.longrepr)[-1500:] if rep.failed else "")
        with open(m3cli.RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        m3cli.last_invocation.clear()
