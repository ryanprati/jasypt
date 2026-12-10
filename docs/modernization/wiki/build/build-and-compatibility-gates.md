# Build and Compatibility Gates

## Build entry points

- Every module keeps its own standalone `pom.xml`. The optional root `pom.xml` is a local aggregator that lists `jasypt` first, then the 13 integration modules. It is not deployed. The demo WARs and `jasypt-dist` are not part of it.
- The 13 integration modules depend on `org.jasypt:jasypt:${project.version}`, i.e. the in-repo core snapshot, not a released core. The demo WARs still point at released versions and are outside the aggregator and the bypass guard.
- The toolchain is Temurin JDK 8 with Maven 3.9.x. The core stays at `source/target 1.6`.
- `build-support/maven-settings.xml` (passed with `-s`) mirrors the legacy plain-HTTP repository ids to HTTPS. Maven 3.9 blocks plain HTTP. The ids are `jboss-nexus-repository` for hibernate3/4/5 and `org.springframework.maven.milestone` for spring3/31/4. Module POMs are not edited for repository issues.
- Release-only plugins are skipped on the command line, never in the POMs: `-Dgpg.skip=true -Dmaven.javadoc.skip=true`.
- `javax.transaction:jta:1.0.1B` was never published to Maven Central. With the user's approval, `jasypt-hibernate3` and `jasypt-acegisecurity` use the API-compatible `org.apache.geronimo.specs:geronimo-jta_1.0.1B_spec:1.0.1` in `provided` scope instead. In acegisecurity it is also excluded from `acegi-security`. This is the only dependency deviation, and it changes no runtime behavior.
- The authoritative install, build, run, test and smoke commands are the [lifecycle scripts](../../lifecycle/lifecycle-scripts.md). The "run" surface is the CLI main classes in `org.jasypt.intf.cli`, run from `jasypt/target/jasypt-<version>.jar`. The `-lite` jar does not contain the CLI classes.

## Regression gates

1. **Baseline test set** (`jasypt/docs/baseline-tests.md`): every test class that passed on the unmodified code must stay green. Existing tests are never edited. New tests are only added.
2. **Golden vectors** (`jasypt/src/test/resources/golden/`, format documented in its `README.txt`): generated once by `org.jasypt.golden.GoldenVectorGenerator` from the pre-SPI code.
   - `GoldenVectorCompatibilityTest` replays them. Deterministic vectors (fixed salt/IV PBE, digests, unsalted password hashes, `Digester`) must match byte-for-byte. Random-salt vectors must `decrypt()`/`matches()`.
   - The test also fails on missing files, count mismatches, or missing coverage categories.
   - **The vector files must never be regenerated.** If a change requires different vectors, that is a compatibility break, not a test update.
3. **Functional CLI tests** (`.mcode/functional-tests/`): pytest drives the CLI jar to check policy overrides (sysprop, env, config file), provider selection (sysprop, ServiceLoader), and that the `listAlgorithms` output is unchanged.
4. **Bypass guard** (`forbiddenapis` at `verify` in all 14 modules) plus its negative check `guard_check`, which copies the core and one module to a temp directory, adds a bypass class and expects the build to fail. See [Architecture Overview](../architecture/architecture-overview.md).

## Test isolation for global crypto state

`CryptoProviders` and `CryptoPolicy` are process-wide.

- Tests that touch them restore state in `tearDown`: `CryptoProviders.reset()` (or `setDefault(null)`), `CryptoPolicy.reset()`, the original system properties, and the context class loader.
- ServiceLoader discovery is tested with a services file generated in a temp directory and loaded through a `URLClassLoader` set as the context class loader.
- Neither `META-INF/services/org.jasypt.crypto.CryptoProvider` nor `jasypt-crypto.properties` may be placed on the default test classpath, because either would silently change every other test. A guard test enforces this.
- `RecordingCryptoProvider` (test scope, `org.jasypt.crypto`) wraps `JcaCryptoProvider` and records every call. Use it to prove that a consumer routes through the SPI.
- End-to-end discovery (`-Djasypt.crypto.provider` and `ServiceLoader`) runs in extra forked surefire executions in `jasypt/pom.xml` (surefire pinned to 3.2.5). Their test classes are named `*ForkedIT`, which the default includes do not match, and their `setUp` fails when the fork setup is missing. The ServiceLoader services file lives in `jasypt/src/test/serviceloader/` and reaches only that fork through `additionalClasspathElements`; `CryptoProvidersTest.testNoServicesFileOnDefaultClasspath` guards the default classpath.
- Core attaches its test classes as a test-jar (`maven-jar-plugin` `test-jar` goal in `jasypt/pom.xml`). Integration modules that need core test helpers (the Spring 3/3.1/4 `CryptoAgilityNamespaceTest` and its `crypto-agility-spring.xml`) depend on `org.jasypt:jasypt:${project.version}` with `<type>test-jar</type>` in test scope and use `org.jasypt.crypto.RecordingCryptoProvider` directly. There are no per-module copies. Because of this, core must be installed (`mvn install`, not just `verify`) before the modules build.
