"""Fixtures for milestone 2 functional tests (run this directory on its own:
pytest .mcode/functional-tests/2/)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m2cli  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def core_jar_present():
    assert os.path.isfile(m2cli.CORE_JAR), \
        "core jar not built: %s (run lifecycle build)" % m2cli.CORE_JAR
    if os.path.exists(m2cli.RESULTS_FILE):
        os.remove(m2cli.RESULTS_FILE)


@pytest.fixture(scope="session")
def ft2_build():
    """Compile the ftrun2 test CryptoProviders into a temp jar (removed on teardown)."""
    work = tempfile.mkdtemp(prefix="ftrun2_jasypt_")
    classes = os.path.join(work, "classes")
    os.makedirs(classes)
    src_dir = os.path.join(m2cli.HERE, "java", "ftrun2")
    sources = [os.path.join(src_dir, f) for f in sorted(os.listdir(src_dir)) if f.endswith(".java")]
    subprocess.run([m2cli.JAVAC, "-source", "1.6", "-target", "1.6", "-nowarn",
                    "-cp", m2cli.CORE_JAR, "-d", classes] + sources,
                   check=True, capture_output=True)
    jar = os.path.join(work, "ftrun2-providers.jar")
    subprocess.run([m2cli.JAR, "cf", jar, "-C", classes, "ftrun2"], check=True, capture_output=True)
    yield {"work": work, "jar": jar, "cp": m2cli.CORE_JAR + os.pathsep + jar}
    shutil.rmtree(work, ignore_errors=True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.failed):
        rec = dict(m2cli.last_invocation)
        rec["test"] = item.name
        rec["file"] = os.path.basename(str(item.fspath))
        rec["outcome"] = rep.outcome
        rec["duration_ms"] = round(rep.duration * 1000, 1)
        rec["error"] = (str(rep.longrepr)[-1500:] if rep.failed else "")
        with open(m2cli.RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        m2cli.last_invocation.clear()
