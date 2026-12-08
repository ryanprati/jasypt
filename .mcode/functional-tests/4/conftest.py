"""Fixtures for milestone 4 functional tests (run this directory on its own:
pytest .mcode/functional-tests/4/).

Requires the lifecycle `build` (core + integration module jars in */target and
installed in the local Maven repository)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m4cli  # noqa: E402

SPRING_MODULES = ["jasypt-spring3", "jasypt-spring31", "jasypt-spring4"]
SECURITY_MODULES = ["jasypt-springsecurity2", "jasypt-springsecurity3", "jasypt-springsecurity4",
                    "jasypt-acegisecurity"]


@pytest.fixture(scope="session", autouse=True)
def core_jar_present():
    assert os.path.isfile(m4cli.CORE_JAR), \
        "core jar not built: %s (run lifecycle build)" % m4cli.CORE_JAR
    if os.path.exists(m4cli.RESULTS_FILE):
        os.remove(m4cli.RESULTS_FILE)


@pytest.fixture(scope="session")
def work():
    d = tempfile.mkdtemp(prefix="ftrun4_jasypt_")
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _compile(src_dir, classpath, out_dir):
    sources = []
    for root, _, files in os.walk(src_dir):
        sources += [os.path.join(root, f) for f in sorted(files) if f.endswith(".java")]
    os.makedirs(out_dir, exist_ok=True)
    p = subprocess.run([m4cli.JAVAC, "-nowarn", "-cp", classpath, "-d", out_dir] + sources,
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


@pytest.fixture(scope="session")
def ft4(work):
    """ftrun4 classes (recording / Bouncy Castle providers, security harness,
    algorithm-list oracle) compiled against the core jar only.

    cp     : core jar + ftrun4 classes
    bc_cp  : + bcprov (the test-scoped Bouncy Castle jar of the core POM)
    svc_cp : + a jar with META-INF/services/org.jasypt.crypto.CryptoProvider -> FtBouncyCastleProvider
    """
    classes = os.path.join(work, "core-classes")
    _compile(os.path.join(m4cli.HERE, "java", "ftrun4"), m4cli.CORE_JAR, classes)
    bc = _module_classpath("jasypt", work, scope="test")
    bc_jars = [j for j in bc.split(os.pathsep) if "bcprov" in os.path.basename(j)]
    assert bc_jars, "bcprov not on the core test classpath: %s" % bc
    svc_root = os.path.join(work, "svc")
    meta = os.path.join(svc_root, "META-INF", "services")
    os.makedirs(meta)
    with open(os.path.join(meta, "org.jasypt.crypto.CryptoProvider"), "w") as f:
        f.write(m4cli.BC_PROVIDER + "\n")
    svc_jar = os.path.join(work, "ftrun4-svc.jar")
    subprocess.run([m4cli.JAR, "cf", svc_jar, "-C", svc_root, "."], check=True, capture_output=True)
    cp = m4cli.CORE_JAR + os.pathsep + classes
    return {
        "classes": classes,
        "cp": cp,
        "bc_cp": cp + os.pathsep + bc_jars[0],
        "svc_cp": cp + os.pathsep + bc_jars[0] + os.pathsep + svc_jar,
    }


_CP_CACHE = {}


def _module_classpath(module, work, scope="runtime"):
    """Maven dependency classpath of a module (from the local repository), with
    the repo-built core jar instead of the installed one."""
    key = (module, scope)
    if key in _CP_CACHE:
        return _CP_CACHE[key]
    out = os.path.join(work, "cp-%s-%s.txt" % (module, scope))
    p = subprocess.run(
        ["mvn", "-B", "-q", "-s", m4cli.SETTINGS,
         "org.apache.maven.plugins:maven-dependency-plugin:3.6.1:build-classpath",
         "-Dmdep.includeScope=" + scope, "-Dmdep.outputFile=" + out],
        cwd=os.path.join(m4cli.REPO, module), capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-2000:]
    with open(out) as f:
        jars = [j for j in f.read().strip().split(os.pathsep) if j]
    jars = [m4cli.CORE_JAR if os.path.basename(j) == "jasypt-%s.jar" % m4cli.VERSION else j
            for j in jars]
    if module != "jasypt":
        mod_jar = os.path.join(m4cli.REPO, module, "target", "%s-%s.jar" % (module, m4cli.VERSION))
        assert os.path.isfile(mod_jar), "module jar not built: %s" % mod_jar
        jars.insert(0, mod_jar)
    cp = os.pathsep.join(jars)
    _CP_CACHE[key] = cp
    return cp


@pytest.fixture(scope="session")
def spring_cp(work, ft4):
    """module -> classpath (module jar + Spring deps + core jar + ftrun4 +
    FtSpringHarness compiled against that module's Spring version)."""
    result = {}

    def get(module):
        if module not in result:
            # "test" scope: Spring itself is "provided" in these POMs
            mcp = _module_classpath(module, work, scope="test")
            out = os.path.join(work, "spring-classes-" + module)
            _compile(os.path.join(m4cli.HERE, "java", "spring"),
                     mcp + os.pathsep + ft4["classes"], out)
            result[module] = mcp + os.pathsep + ft4["classes"] + os.pathsep + out
        return result[module]
    return get


@pytest.fixture(scope="session")
def security_cp(work, ft4):
    def get(module):
        return _module_classpath(module, work, scope="test") + os.pathsep + ft4["classes"]
    return get


@pytest.fixture
def log_path(tmp_path):
    return str(tmp_path / "ftrun4_provider.log")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.failed):
        rec = dict(m4cli.last_invocation)
        rec["test"] = item.name
        rec["file"] = os.path.basename(str(item.fspath))
        rec["outcome"] = rep.outcome
        rec["duration_ms"] = round(rep.duration * 1000, 1)
        rec["error"] = (str(rep.longrepr)[-1500:] if rep.failed else "")
        with open(m4cli.RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        m4cli.last_invocation.clear()
