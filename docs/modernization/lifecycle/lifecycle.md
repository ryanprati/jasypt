# Lifecycle: Target

## Overview
Jasypt 1.9.4-SNAPSHOT is a Java encryption **library** (no server, no database). The repo
`the repository root` contains:

- `jasypt/` - core library (standalone pom, source/target 1.6, JUnit 3.8.1).
- Integration modules (standalone poms depending on `org.jasypt:jasypt:1.9.4-SNAPSHOT`):
  jasypt-spring2, jasypt-spring3, jasypt-spring31, jasypt-spring4, jasypt-hibernate3/4/5,
  jasypt-springsecurity2/3/4, jasypt-acegisecurity, jasypt-wicket13, jasypt-wicket15.
- A local optional aggregator `pom.xml` at the repo root (core first, then the 13 integration modules).
- Demo WARs (jasypt-spring3/31/4-testapp) and jasypt-dist are out of scope (not built).

"Running" the application means executing the library's CLI main classes (the same classes the
`jasypt-dist/src/main/bin/*.sh` wrappers call) from the built core jar.

No database / external service: no `seed_db`. Hibernate module tests use embedded HSQLDB from their POMs.

## Environment
- Operating system: Linux
- Working directory: `the repository root` (aggregator root)
- Runtime: Temurin JDK 8 (`/opt/temurin-8`, `JAVA_HOME` set), Maven 3.9.11 (`/opt/maven`), both on PATH.
  Maven Central, repo.spring.io and repository.jboss.org must be reachable over HTTPS.
- Environment variables:
  - `JASYPT_VERSION=1.9.4-SNAPSHOT` - version of the built jars (used to locate `jasypt/target/jasypt-$JASYPT_VERSION.jar`).
  - `MAVEN_SETTINGS_FILE=build-support/maven-settings.xml` - repo-relative Maven settings file passed with `-s`.
  - `MAVEN_SKIP_FLAGS=-Dgpg.skip=true -Dmaven.javadoc.skip=true` - skips signing (no GPG key in sandbox) and javadoc jar generation. No POM is modified.
  - `MVN_REACTOR_PROJECTS=jasypt,jasypt-spring2,jasypt-spring3,jasypt-spring31,jasypt-spring4,jasypt-hibernate3,jasypt-hibernate4,jasypt-hibernate5,jasypt-springsecurity2,jasypt-springsecurity3,jasypt-springsecurity4,jasypt-acegisecurity,jasypt-wicket13,jasypt-wicket15` - all 14 aggregator modules built/tested via `-pl`. See "JTA spec jar substitution".
  - `CLI_DEMO_INPUT=hello`, `CLI_DEMO_PASSWORD=secret` - demo (non-sensitive) inputs for the CLI run.

### Maven settings (build-support/maven-settings.xml)
Maven 3.9 blocks plain-HTTP repositories. Without touching any module POM, the build-support
settings file mirrors the legacy HTTP repository ids to HTTPS:
- `jboss-nexus-repository` (hibernate3/4/5) -> `https://repository.jboss.org/nexus/content/groups/public-jboss/`
- `org.springframework.maven.milestone` (spring3/31/4) -> `https://repo.spring.io/milestone`

### JTA spec jar substitution (user-approved)
`javax.transaction:jta:1.0.1B` was never published to Maven Central (Sun licensing; only its POM is there).
At the user's request, the two modules that need it use the API-compatible
`org.apache.geronimo.specs:geronimo-jta_1.0.1B_spec:1.0.1` from Central instead, in `provided` scope
(compile/test classpath only, so no runtime or crypto behavior changes):
- **jasypt-hibernate3**: the direct `jta:1.0.1B` test dependency is replaced by the Geronimo spec jar.
- **jasypt-acegisecurity**: `javax.transaction:jta` is excluded from `acegi-security` (it came via
  spring-dao 2.0-m2), and the Geronimo spec jar is added as `provided`/optional.

Both modules are back in `MVN_REACTOR_PROJECTS`.

## Execution Order
1. `install` - prints toolchain, installs the core jar into `~/.m2`, resolves all compile/test dependencies of the reactor (`test-compile`, tests skipped).
2. `build` - `clean install` of all reactor modules, tests skipped. Depends on install (network-resolved deps).
3. `run` - CLI encrypt -> decrypt round trip + digest using the built core jar. Depends on build.
4. `healthcheck` - `AlgorithmRegistryCLI` lists algorithms from the built core jar. Depends on build.
5. `smoke` - CLI round trip (PBEWithMD5AndTripleDES) and salted SHA-256 digest using the core jar. Depends on build.
6. `test` - full test run (`verify`) of all reactor modules; the regression gate.
7. `guard_check` - negative check of the forbiddenapis crypto-signatures guard (Testing Strategy 6) on throwaway copies. Depends on build (core jar + `crypto-signatures@txt` installed in `~/.m2`).

No script is a background process (library; the CLI exits).

## Scripts

### install
`mvn -s $MAVEN_SETTINGS_FILE $MAVEN_SKIP_FLAGS -DskipTests -pl jasypt install`, then
`mvn ... -DskipTests -pl "$MVN_REACTOR_PROJECTS" test-compile` (dependency:go-offline is not used: it tries to resolve optional transitive artifacts such as hessian:3.0.20 that are not published) from the aggregator root.

### build
`mvn -s $MAVEN_SETTINGS_FILE $MAVEN_SKIP_FLAGS -DskipTests -pl "$MVN_REACTOR_PROJECTS" clean install`, then
asserts `jasypt/target/jasypt-$JASYPT_VERSION.jar` exists. Tests are compiled but not run.

### run
Runs `org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI` (`verbose=false input=$CLI_DEMO_INPUT password=$CLI_DEMO_PASSWORD`),
feeds the output to `JasyptPBEStringDecryptionCLI` and asserts it equals `$CLI_DEMO_INPUT`, then runs
`JasyptStringDigestCLI input=$CLI_DEMO_INPUT`. Classpath is just the core jar. Exits when done (foreground).

### healthcheck
Single attempt: `java -classpath jasypt/target/jasypt-$JASYPT_VERSION.jar org.jasypt.intf.cli.AlgorithmRegistryCLI listAlgorithms.sh`,
output must contain `PBEWITHMD5ANDDES` and `SHA-256`.

### smoke
Uses `jasypt/target/jasypt-$JASYPT_VERSION.jar` (the `-lite` assembly jar excludes the CLI classes): encrypt/decrypt `$CLI_DEMO_INPUT` with
`algorithm=PBEWithMD5AndTripleDES` and assert the round trip; run `JasyptStringDigestCLI algorithm=SHA-256`
twice and assert both outputs are non-empty and differ (random salt).

### test
`mvn -s $MAVEN_SETTINGS_FILE $MAVEN_SKIP_FLAGS --fail-at-end -pl "$MVN_REACTOR_PROJECTS" verify`. Runs surefire in
every module (and anything bound to `verify`, e.g. the forbiddenapis guard added later). Any test failure
fails the script. New tests (e.g. golden-vector tests under `jasypt/src/test`) are picked up automatically.

### guard_check
Runs the committed `build-support/crypto-guard-negative-check.sh` (uses `$MAVEN_SETTINGS_FILE` and `$MAVEN_SKIP_FLAGS`).
It copies `jasypt/` (`pom.xml`, `src/`, `LICENSE.txt`, `NOTICE.txt`; never `target/`) and `jasypt-wicket15` into a
`mktemp -d` directory (deleted on exit), adds a throwaway `BypassesCryptoProvider` class calling
`MessageDigest.getInstance("MD5")`, and runs `mvn -B -s <settings> $MAVEN_SKIP_FLAGS -DskipTests verify` per fixture:
- `core-control` (fixture in `org.jasypt.crypto`) must PASS;
- `core-outside` (`org.jasypt.guardcheck`) and `core-subpackage` (`org.jasypt.crypto.guardcheck`) must FAIL;
- `module-control` (unmodified wicket15 copy) must PASS; `module-bypass` (wicket15 + fixture) must FAIL via the
  `org.jasypt:jasypt:1.9.4-SNAPSHOT:crypto-signatures@txt` signatures artifact.
Every expected failure must come from `de.thetaphi:forbiddenapis` with `Forbidden method invocation: java.security.MessageDigest#getInstance`
naming the fixture class. If the core/signatures artifact is missing or stale in `~/.m2`, the module fixtures fail and
the script says to run `build` first. Prints a PASS/FAIL summary per fixture; exits non-zero if any expectation fails.
The repository working tree is never modified.

## Health Criteria
- `build` exits 0 and produces `jasypt/target/jasypt-$JASYPT_VERSION.jar`.
- `healthcheck`: AlgorithmRegistryCLI exits 0 and lists `PBEWITHMD5ANDDES` and `SHA-256`.
- `run`: encrypt/decrypt round trip returns `$CLI_DEMO_INPUT`; digest CLI exits 0.
- `smoke`: exits 0 (round trip matches, salted digests differ).
- `test`: BUILD SUCCESS with 0 failures / 0 errors in every reactor module.
- `guard_check`: exits 0, all five fixtures reported PASS.

Baseline (unmodified code, see `jasypt/docs/baseline-tests.md`): 62 classes / 88 tests over 14 modules -
core 54 tests (53 classes), spring2 8, spring3 9, spring31 7, spring4 7, hibernate3 1, hibernate4 1,
hibernate5 1; springsecurity2/3/4, acegisecurity and wicket13/15 have no tests. All pass.
Added since the baseline: `org.jasypt.golden.GoldenVectorCompatibilityTest` (core, resources in
`jasypt/src/test/resources/golden/`), which makes the core test run take about 2 minutes.

## Ad-Hoc Installed Dependencies
None. JDK 8 and Maven 3.9.11 were pre-installed.
