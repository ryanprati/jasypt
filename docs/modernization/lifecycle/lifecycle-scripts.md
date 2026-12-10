# Lifecycle Scripts

The exact install, build, run, healthcheck, smoke, test and guard-check scripts used to build and validate the modernized library.
Scripts run from the repository root; `$WORKSPACE_DIR` is the directory that contains the `jasypt` checkout.

## Environment variables

| Variable | Value |
|---|---|
| `CLI_DEMO_INPUT` | `hello` |
| `JASYPT_VERSION` | `1.9.4-SNAPSHOT` |
| `MAVEN_SKIP_FLAGS` | `-Dgpg.skip=true -Dmaven.javadoc.skip=true` |
| `CLI_DEMO_PASSWORD` | `secret` |
| `MAVEN_SETTINGS_FILE` | `build-support/maven-settings.xml` |
| `MVN_REACTOR_PROJECTS` | `jasypt,jasypt-spring2,jasypt-spring3,jasypt-spring31,jasypt-spring4,jasypt-hibernate4,jasypt-hibernate5,jasypt-springsecurity2,jasypt-springsecurity3,jasypt-springsecurity4,jasypt-wicket13,jasypt-wicket15` |

No secrets are required.

## Execution order

1. `install`
2. `build`
3. `run`
4. `healthcheck`
5. `smoke`
6. `test`
7. `guard_check`

## install

```bash
#!/bin/bash
set -e
set -o pipefail
# Resolve all plugins/dependencies and install the core jasypt 1.9.4-SNAPSHOT into the local ~/.m2
# repository so that standalone integration-module builds can resolve it, then resolve every
# compile/test dependency of all reactor modules (test-compile, no tests run).
echo "java: $(command -v java)"
java -version
echo "mvn: $(command -v mvn)"
mvn -v
cd "$WORKSPACE_DIR/jasypt"
( while true; do sleep 30; echo "[heartbeat] install still running..."; done ) &
HB=$!
trap 'kill $HB 2>/dev/null' EXIT
mvn -B -s "$WORKSPACE_DIR/jasypt/$MAVEN_SETTINGS_FILE" $MAVEN_SKIP_FLAGS -DskipTests -pl jasypt install
mvn -B -s "$WORKSPACE_DIR/jasypt/$MAVEN_SETTINGS_FILE" $MAVEN_SKIP_FLAGS -DskipTests -pl "$MVN_REACTOR_PROJECTS" test-compile
```

## build

```bash
#!/bin/bash
set -e
set -o pipefail
# Compile and package the core library and the buildable integration modules in one reactor
# (core first) via the local aggregator pom.xml, tests skipped, and install them into ~/.m2.
cd "$WORKSPACE_DIR/jasypt"
( while true; do sleep 30; echo "[heartbeat] build still running..."; done ) &
HB=$!
trap 'kill $HB 2>/dev/null' EXIT
mvn -B -s "$WORKSPACE_DIR/jasypt/$MAVEN_SETTINGS_FILE" $MAVEN_SKIP_FLAGS -DskipTests -pl "$MVN_REACTOR_PROJECTS" clean install
ls -l "$WORKSPACE_DIR/jasypt/jasypt/target/jasypt-$JASYPT_VERSION.jar"
```

## run

```bash
#!/bin/bash
set -e
set -o pipefail
# Run the library's command-line tools (same main classes the jasypt-dist bin/*.sh scripts invoke)
# from the freshly built core jar: encrypt -> decrypt round trip, and a digest.
CORE_JAR="$WORKSPACE_DIR/jasypt/jasypt/target/jasypt-$JASYPT_VERSION.jar"
ls -l "$CORE_JAR"
ENC_OUT=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI encrypt.sh verbose=false "input=$CLI_DEMO_INPUT" "password=$CLI_DEMO_PASSWORD")
echo "encrypted: $ENC_OUT"
DEC_OUT=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI decrypt.sh verbose=false "input=$ENC_OUT" "password=$CLI_DEMO_PASSWORD")
echo "decrypted: $DEC_OUT"
test "$DEC_OUT" = "$CLI_DEMO_INPUT"
java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptStringDigestCLI digest.sh "input=$CLI_DEMO_INPUT"
echo "CLI round trip OK"
```

## healthcheck

```bash
#!/bin/bash
set -e
set -o pipefail
# Single-attempt check that the built core jar is loadable and its JCA algorithm registry works.
CORE_JAR="$WORKSPACE_DIR/jasypt/jasypt/target/jasypt-$JASYPT_VERSION.jar"
OUT=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.AlgorithmRegistryCLI listAlgorithms.sh)
echo "$OUT"
echo "$OUT" | grep -q "PBEWITHMD5ANDDES"
echo "$OUT" | grep -q "SHA-256"
echo "healthcheck OK"
```

## smoke

```bash
#!/bin/bash
set -e
set -o pipefail
# Smoke: exercise the built artifacts end-to-end through the CLIs.
# 1) PBE encrypt -> decrypt round trip using the core jar (non-default algorithm).
# 2) Two digests of the same input must differ (random salt) and both be non-empty.
CORE_JAR="$WORKSPACE_DIR/jasypt/jasypt/target/jasypt-$JASYPT_VERSION.jar"
ls -l "$CORE_JAR"
ENC_OUT=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI encrypt.sh verbose=false "input=$CLI_DEMO_INPUT" "password=$CLI_DEMO_PASSWORD" algorithm=PBEWithMD5AndTripleDES)
echo "encrypted (PBEWithMD5AndTripleDES): $ENC_OUT"
DEC_OUT=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI decrypt.sh verbose=false "input=$ENC_OUT" "password=$CLI_DEMO_PASSWORD" algorithm=PBEWithMD5AndTripleDES)
echo "decrypted: $DEC_OUT"
test "$DEC_OUT" = "$CLI_DEMO_INPUT"
D1=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptStringDigestCLI digest.sh verbose=false "input=$CLI_DEMO_INPUT" algorithm=SHA-256)
D2=$(java -classpath "$CORE_JAR" org.jasypt.intf.cli.JasyptStringDigestCLI digest.sh verbose=false "input=$CLI_DEMO_INPUT" algorithm=SHA-256)
echo "digest 1: $D1"
echo "digest 2: $D2"
test -n "$D1"
test "$D1" != "$D2"
echo "smoke OK"
```

## test

```bash
#!/bin/bash
set -e
set -o pipefail
# Regression gate: full JUnit run of the core library and every buildable integration module.
# Runs to the 'verify' phase so build-time checks bound to verify (e.g. forbiddenapis) also count.
# --fail-at-end lets every module report its results; any test failure still fails the script.
cd "$WORKSPACE_DIR/jasypt"
( while true; do sleep 30; echo "[heartbeat] tests still running..."; done ) &
HB=$!
trap 'kill $HB 2>/dev/null' EXIT
mvn -B -s "$WORKSPACE_DIR/jasypt/$MAVEN_SETTINGS_FILE" $MAVEN_SKIP_FLAGS --fail-at-end -pl "$MVN_REACTOR_PROJECTS" verify
```

## guard_check

```bash
#!/bin/bash
set -e
set -o pipefail
# Negative check for the forbiddenapis crypto-signatures guard (Testing Strategy 6).
# Runs `mvn verify` on throwaway copies (mktemp -d, auto-deleted) of the core and of one
# integration module with a MessageDigest.getInstance bypass class: outside org.jasypt.crypto
# and in a subpackage of it the build must FAIL with the forbiddenapis violation; the control
# copies must PASS. Requires the lifecycle `build` (core + crypto-signatures@txt in ~/.m2).
cd "$WORKSPACE_DIR/jasypt"
( while true; do sleep 30; echo "[heartbeat] guard_check still running..."; done ) &
HB=$!
trap 'kill $HB 2>/dev/null' EXIT
bash build-support/crypto-guard-negative-check.sh
```
