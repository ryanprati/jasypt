#!/bin/bash
# =============================================================================
#
#   Copyright (c) 2007-2010, The JASYPT team (http://www.jasypt.org)
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# =============================================================================
#
# crypto-guard-negative-check.sh
#
# Repeatable negative check for the forbiddenapis "crypto-signatures" guard
# (jasypt/src/build/crypto-signatures.txt). It proves that the guard REJECTS a
# deliberately introduced direct JCA lookup
# (java.security.MessageDigest.getInstance("MD5")) outside the exempt
# org.jasypt.crypto package, and that the exemption does not widen.
#
# Nothing in the repository is modified: every fixture runs `mvn verify` on a
# throwaway copy (pom.xml + src/ + LICENSE/NOTICE, never target/) inside a
# fresh `mktemp -d` directory that is deleted on exit.
#
# Fixtures (each runs `mvn -B -s <settings> $MAVEN_SKIP_FLAGS -DskipTests verify`):
#   core-control      core copy + fixture class IN org.jasypt.crypto      -> must PASS
#                     (proves the copy builds and the exemption works, so
#                     the failures below come from the guard)
#   core-outside      core copy + fixture in org.jasypt.guardcheck        -> must FAIL
#   core-subpackage   core copy + fixture in org.jasypt.crypto.guardcheck -> must FAIL
#                     (the org.jasypt.crypto exemption must not cover subpackages)
#   module-control    unmodified copy of $GUARD_CHECK_MODULE              -> must PASS
#   module-bypass     module copy + fixture in org.jasypt.guardcheck      -> must FAIL
#                     (signatures consumed as the core's attached artifact
#                     org.jasypt:jasypt:<version>:crypto-signatures@txt)
# A failing fixture must fail in the forbiddenapis plugin, and its output must
# contain the violation for java.security.MessageDigest#getInstance naming the
# fixture class.
#
# Usage (from anywhere; paths are resolved from this script's location):
#   bash build-support/crypto-guard-negative-check.sh
#
# Prerequisite for the module fixtures: the core
# org.jasypt:jasypt:<version> jar and its crypto-signatures@txt artifact must
# be installed in the local Maven repository (run the lifecycle `build`
# script, or `mvn -s build-support/maven-settings.xml -DskipTests -pl jasypt install`).
#
# Environment (all optional):
#   MAVEN_SETTINGS_FILE   settings file, repo-relative or absolute
#                         (default: build-support/maven-settings.xml)
#   MAVEN_SKIP_FLAGS      extra Maven flags
#                         (default: -Dgpg.skip=true -Dmaven.javadoc.skip=true)
#   MAVEN_REPO_LOCAL      local repository used to check the prerequisite
#                         (default: -Dmaven.repo.local in the flags/MAVEN_OPTS,
#                         else <localRepository> of the settings file,
#                         else <JVM user.home>/.m2/repository)
#   GUARD_CHECK_MODULE    integration module for the module fixtures
#                         (default: jasypt-wicket15)
#   GUARD_CHECK_MVN_ARGS  additional Maven arguments, e.g. -o
#   MVN                   Maven executable (default: mvn)
#
# Exit status: 0 if every fixture met its expectation, 1 otherwise.
# =============================================================================

set -u
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CORE_DIR="$REPO_ROOT/jasypt"

MVN="${MVN:-mvn}"
SETTINGS_FILE="${MAVEN_SETTINGS_FILE:-build-support/maven-settings.xml}"
case "$SETTINGS_FILE" in
  /*) ;;
  *) SETTINGS_FILE="$REPO_ROOT/$SETTINGS_FILE" ;;
esac
SKIP_FLAGS="${MAVEN_SKIP_FLAGS:--Dgpg.skip=true -Dmaven.javadoc.skip=true}"
EXTRA_ARGS="${GUARD_CHECK_MVN_ARGS:-}"
MODULE="${GUARD_CHECK_MODULE:-jasypt-wicket15}"

FIXTURE_CLASS="BypassesCryptoProvider"
FORBIDDEN_SIGNATURE="java.security.MessageDigest#getInstance"

if [ ! -f "$SETTINGS_FILE" ]; then
  echo "ERROR: Maven settings file not found: $SETTINGS_FILE" >&2
  exit 1
fi
if [ ! -f "$CORE_DIR/pom.xml" ] || [ ! -f "$CORE_DIR/src/build/crypto-signatures.txt" ]; then
  echo "ERROR: core module or its crypto-signatures.txt not found under $CORE_DIR" >&2
  exit 1
fi
if [ ! -f "$REPO_ROOT/$MODULE/pom.xml" ]; then
  echo "ERROR: integration module not found: $REPO_ROOT/$MODULE" >&2
  exit 1
fi

# Project version = first <version> element of the core POM (it has no parent).
VERSION="$(sed -n 's:.*<version>\([^<]*\)</version>.*:\1:p' "$CORE_DIR/pom.xml" | head -n 1)"
if [ -z "$VERSION" ]; then
  echo "ERROR: could not read the project version from $CORE_DIR/pom.xml" >&2
  exit 1
fi

# Local repository, resolved the way Maven does: -Dmaven.repo.local, then the
# settings file's <localRepository>, then ${user.home}/.m2/repository. The JVM's
# user.home comes from the password database and can differ from $HOME.
M2_REPO="${MAVEN_REPO_LOCAL:-}"
if [ -z "$M2_REPO" ]; then
  M2_REPO="$(echo " $SKIP_FLAGS $EXTRA_ARGS ${MAVEN_OPTS:-} " \
    | sed -n 's:.*[[:space:]]-Dmaven\.repo\.local=\([^[:space:]]*\).*:\1:p')"
fi
if [ -z "$M2_REPO" ]; then
  M2_REPO="$(sed -n 's:.*<localRepository>\([^<]*\)</localRepository>.*:\1:p' "$SETTINGS_FILE" | head -n 1)"
fi
if [ -z "$M2_REPO" ]; then
  JVM_USER_HOME="$(java -XshowSettings:properties -version 2>&1 \
    | sed -n 's/^[[:space:]]*user\.home = \(.*\)$/\1/p' | head -n 1)"
  M2_REPO="${JVM_USER_HOME:-$HOME}/.m2/repository"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/jasypt-guard-check.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

RESULTS=()
FAILED=0

record() { # <PASS|FAIL> <fixture> <detail>
  RESULTS+=("$1  $2: $3")
  if [ "$1" != "PASS" ]; then
    FAILED=1
  fi
  echo "==> $1  $2: $3"
}

# Copy a standalone module (pom.xml, src/, LICENSE.txt/NOTICE.txt resources),
# never its target/ directory.
copy_module() { # <source module dir> <destination dir>
  local src="$1" dest="$2" f
  mkdir -p "$dest"
  cp "$src/pom.xml" "$dest/"
  cp -R "$src/src" "$dest/src"
  for f in LICENSE.txt NOTICE.txt; do
    if [ -f "$src/$f" ]; then
      cp "$src/$f" "$dest/"
    fi
  done
}

# Add the throwaway bypass class (Java 6 compatible) in the given package.
add_fixture() { # <module copy dir> <java package>
  local dest="$1" pkg="$2" dir
  dir="$dest/src/main/java/$(echo "$pkg" | tr '.' '/')"
  mkdir -p "$dir"
  cat > "$dir/$FIXTURE_CLASS.java" <<EOF
package $pkg;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Throwaway fixture generated by build-support/crypto-guard-negative-check.sh.
 * It obtains a MessageDigest directly from the JCA, bypassing
 * org.jasypt.crypto.CryptoProvider; the forbiddenapis guard must reject it
 * outside the org.jasypt.crypto package.
 */
public final class $FIXTURE_CLASS {

    private $FIXTURE_CLASS() {
        super();
    }

    public static byte[] md5(final byte[] input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5").digest(input);
    }

}
EOF
}

run_verify() { # <module copy dir> <log file>
  local dir="$1" log="$2"
  echo "    mvn -B -s $SETTINGS_FILE $SKIP_FLAGS $EXTRA_ARGS -DskipTests verify   (in $dir)"
  # shellcheck disable=SC2086  # flag lists are intentionally word-split
  (cd "$dir" && "$MVN" -B -s "$SETTINGS_FILE" $SKIP_FLAGS $EXTRA_ARGS -DskipTests verify) > "$log" 2>&1
}

show_log_tail() { # <log file>
  echo "    ---- last 40 lines of the Maven output ----"
  tail -n 40 "$1" | sed 's/^/    | /'
  echo "    -------------------------------------------"
}

expect_pass() { # <fixture> <module copy dir>
  local name="$1" dir="$2" log="$WORK_DIR/$1.log"
  echo
  echo "--- [$name] expecting BUILD SUCCESS"
  if run_verify "$dir" "$log"; then
    grep -E "forbiddenapis.*check|Scanned [0-9]+ class file|No forbidden API" "$log" | sed 's/^/    /'
    if grep -q "forbiddenapis:[^ ]*:check" "$log"; then
      record PASS "$name" "verify succeeded and the forbiddenapis check ran"
    else
      record FAIL "$name" "verify succeeded but the forbiddenapis check did not run"
    fi
  else
    show_log_tail "$log"
    record FAIL "$name" "verify failed, but this control copy must build"
  fi
}

expect_reject() { # <fixture> <module copy dir> <fully qualified fixture class>
  local name="$1" dir="$2" fqcn="$3" log="$WORK_DIR/$1.log" ok=1
  echo
  echo "--- [$name] expecting the guard to reject $fqcn"
  if run_verify "$dir" "$log"; then
    show_log_tail "$log"
    record FAIL "$name" "verify SUCCEEDED, the guard did not reject $fqcn"
    return
  fi
  grep -E "Forbidden method invocation|^\[ERROR\][[:space:]]+in |Failed to execute goal de\.thetaphi:forbiddenapis" "$log" \
    | sed 's/^/    /'
  grep -qF "Forbidden method invocation: $FORBIDDEN_SIGNATURE" "$log" || ok=0
  grep -qE "^\[ERROR\][[:space:]]+in ${fqcn//./\\.}( |$)" "$log" || ok=0
  grep -q "Failed to execute goal de\.thetaphi:forbiddenapis" "$log" || ok=0
  if [ "$ok" -eq 1 ]; then
    record PASS "$name" "rejected by forbiddenapis: $FORBIDDEN_SIGNATURE in $fqcn"
  else
    show_log_tail "$log"
    record FAIL "$name" "verify failed, but not with the expected forbiddenapis violation ($FORBIDDEN_SIGNATURE in $fqcn)"
  fi
}

echo "crypto-guard negative check"
echo "  repository : $REPO_ROOT"
echo "  version    : $VERSION"
echo "  settings   : $SETTINGS_FILE"
echo "  skip flags : $SKIP_FLAGS"
echo "  module     : $MODULE"
echo "  work dir   : $WORK_DIR"

# --- Core fixtures ----------------------------------------------------------

copy_module "$CORE_DIR" "$WORK_DIR/core-control"
add_fixture "$WORK_DIR/core-control" "org.jasypt.crypto"
expect_pass "core-control" "$WORK_DIR/core-control"

copy_module "$CORE_DIR" "$WORK_DIR/core-outside"
add_fixture "$WORK_DIR/core-outside" "org.jasypt.guardcheck"
expect_reject "core-outside" "$WORK_DIR/core-outside" "org.jasypt.guardcheck.$FIXTURE_CLASS"

copy_module "$CORE_DIR" "$WORK_DIR/core-subpackage"
add_fixture "$WORK_DIR/core-subpackage" "org.jasypt.crypto.guardcheck"
expect_reject "core-subpackage" "$WORK_DIR/core-subpackage" "org.jasypt.crypto.guardcheck.$FIXTURE_CLASS"

# --- Integration-module fixtures (signatures consumed as an artifact) -------

ARTIFACT_DIR="$M2_REPO/org/jasypt/jasypt/$VERSION"
SIGNATURES_ARTIFACT="$ARTIFACT_DIR/jasypt-$VERSION-crypto-signatures.txt"
CORE_JAR_ARTIFACT="$ARTIFACT_DIR/jasypt-$VERSION.jar"
echo
if [ ! -f "$SIGNATURES_ARTIFACT" ] || [ ! -f "$CORE_JAR_ARTIFACT" ]; then
  echo "    Missing $CORE_JAR_ARTIFACT and/or $SIGNATURES_ARTIFACT."
  echo "    Run the lifecycle 'build' script first (it installs the core and its"
  echo "    crypto-signatures artifact), or: mvn -s build-support/maven-settings.xml -DskipTests -pl jasypt install"
  record FAIL "module-control" "core $VERSION with crypto-signatures@txt is not installed in $M2_REPO; run build first"
  record FAIL "module-bypass" "core $VERSION with crypto-signatures@txt is not installed in $M2_REPO; run build first"
elif ! cmp -s "$SIGNATURES_ARTIFACT" "$CORE_DIR/src/build/crypto-signatures.txt"; then
  echo "    $SIGNATURES_ARTIFACT differs from jasypt/src/build/crypto-signatures.txt."
  echo "    Run the lifecycle 'build' script first to install the current signatures."
  record FAIL "module-control" "installed crypto-signatures@txt is stale; run build first"
  record FAIL "module-bypass" "installed crypto-signatures@txt is stale; run build first"
else
  echo "    using installed signatures artifact $SIGNATURES_ARTIFACT"
  copy_module "$REPO_ROOT/$MODULE" "$WORK_DIR/module-control"
  expect_pass "module-control" "$WORK_DIR/module-control"

  copy_module "$REPO_ROOT/$MODULE" "$WORK_DIR/module-bypass"
  add_fixture "$WORK_DIR/module-bypass" "org.jasypt.guardcheck"
  expect_reject "module-bypass" "$WORK_DIR/module-bypass" "org.jasypt.guardcheck.$FIXTURE_CLASS"
fi

# --- Summary ----------------------------------------------------------------

echo
echo "================ crypto-guard negative check summary ================"
for r in "${RESULTS[@]}"; do
  echo "  $r"
done
echo "====================================================================="
if [ "$FAILED" -ne 0 ]; then
  echo "crypto-guard negative check: FAILED"
  exit 1
fi
echo "crypto-guard negative check: ALL FIXTURES MET EXPECTATIONS"
exit 0
