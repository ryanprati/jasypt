# Engineering Rules

Standing rules every change to this codebase followed during the crypto-agility refactoring, and that future changes should keep following.

## 1. Keep Core Sources Java 6 Compatible

jasypt core compiles at source/target 1.6 on JDK 8 with US-ASCII sources; avoid Java 7+ syntax and library APIs and use JUnit 3.8.1 style tests.

### Context

This applies to all code in `jasypt/src/main` and `jasypt/src/test`, and to the integration modules at their existing source levels.

### Guidelines

- No diamond operator, try-with-resources, multi-catch, lambdas or `java.util.function`. Generics and Java 5 enums are fine.
- `-source 1.6` on JDK 8 does not reject Java 7+ library APIs, so avoid them yourself: `java.util.Objects`, `StandardCharsets`, `java.nio.file`, `ReflectiveOperationException`, `AutoCloseable`, `Integer.compare`, and similar.
- Sources are compiled as US-ASCII. Use `\uXXXX` escapes for non-ASCII literals.
- Tests use JUnit 3.8.1: extend `junit.framework.TestCase`, name methods `testXxx`, and use no annotations.
- Do not bump dependency or plugin versions to work around build problems. Use `build-support/maven-settings.xml` mirrors or command-line skips (`-Dgpg.skip=true -Dmaven.javadoc.skip=true`).

### Rationale

The project holds the toolchain and language level constant (spec decision 7), so the library stays binary-compatible for existing users.

## 2. Preserve Crypto Outputs and Baseline Tests

Refactors must keep golden vectors and the baseline test set green; golden vector files are never regenerated and existing tests are never edited.

### Context

This applies to every change to encryptors, digesters, salt/IV generators, util classes or the crypto SPI and policy.

### Guidelines

- `org.jasypt.golden.GoldenVectorCompatibilityTest` must pass. Never regenerate or edit the files in `jasypt/src/test/resources/golden/`. If a vector mismatches, the code has a compatibility bug.
- Every test class in `jasypt/docs/baseline-tests.md` must stay green. Existing tests are not modified, only added to.
- Built-in `CryptoPolicy` profile values must equal the legacy constants and literals. Changing a default algorithm is out of scope; weak defaults stay as they are and are only flagged in the inventory.
- Tests that touch `CryptoProviders` or `CryptoPolicy` must restore global state in `tearDown` (`reset()`, system properties, context class loader). Never put `META-INF/services/org.jasypt.crypto.CryptoProvider` or `jasypt-crypto.properties` on the default test classpath. Inject `PropertySource`s rather than mutating the JVM environment.

### Rationale

Users hold ciphertexts and hashes produced by older versions. Any change in output or behavior silently orphans their data.

## 3. Route All Crypto Through CryptoProvider

Production code outside `org.jasypt.crypto` must obtain Cipher, SecretKeyFactory, MessageDigest, SecureRandom, PBE parameter specs and algorithm lists only via the CryptoProvider SPI, with defaults from CryptoPolicy profiles.

### Context

This applies to any change in the `jasypt` core or the integration modules that needs a JCA primitive or a default algorithm, iteration count, salt size or IV setting.

### Guidelines

- Get primitives with `CryptoProviders.getDefault()`, or with the instance's `setCryptoProvider` override, through `getCipher`, `getSecretKeyFactory`, `getMessageDigest`, `getSecureRandom`, `createPBEParameterSpec` and `getAlgorithms`. Never call `X.getInstance(...)`, `Security.getAlgorithms` or `new PBEParameterSpec` outside `org.jasypt.crypto`.
- The `forbiddenapis` guard (`jasypt/src/build/crypto-signatures.txt`, run at `verify` in every module) enforces this rule. Never widen the `org/jasypt/crypto/*.class` exclude, add a per-module exclude or a suppression annotation to get a build through: route the call site through the SPI instead. New forbidden JCA entry points go into that single signatures file, which the integration modules consume as the core's attached `crypto-signatures` artifact. Do not copy the file into a module.
- Wrap the existing `Provider` / provider-name settings with `ProviderRef.from(provider, providerName)`, which keeps the legacy precedence.
- Keep the consumer's existing exception translation. The SPI throws raw JCA checked exceptions.
- Default values come from `CryptoPolicy.get("<profile>")`. An explicit constructor argument, setter or config object always wins over the policy. Keep existing public `DEFAULT_*` constants and document them as "built-in default of profile X".
- Consult the provider and the policy only at construction or `initialize()` time, never per operation.
- Consumers with an `initialize()` resolve the profile at its start, not in the constructor, and fill only values that have no setter/config value. Resolve the provider as `setCryptoProvider` > `CryptoProviderAware*Config` > `CryptoProviders.getDefault()`. Pass the resolved provider to any default generator the consumer creates itself, using the `(algorithm, CryptoProvider)` constructors, and to its clones and internal helper instances.
- Util classes select a profile with `setProfile(...)` on their internal Standard object. Do not copy profile values into explicit setters, because that would outrank a later config.
- Setters never call `CryptoPolicy.get()`. If a setter toggles between an explicit value and "use the defaults" (for example `ConfigurablePasswordEncryptor.setPlainDigest`), record the choice in a field and apply it right before the first use; the "defaults" branch sets nothing, so a `*Config` object or the profile still fills the values at `initialize()`. Such a setter throws `AlreadyInitializedException` once the delegate is initialized.
- A policy key that is accepted but has no effect for a profile must not be ignored silently. Log a `java.util.logging` WARNING from `CryptoPolicy` (deduplicated per policy instance, profile, source and value) that names the key that does take effect. Outputs must not change.
- When a consumer starts routing through the SPI, update its row's "Routes through" column in `jasypt/docs/crypto-inventory.md`.
- Before writing new wiring, look for a shared helper in `org.jasypt.crypto`. For example, `CryptoProviders.obtainSecureRandom(providerOrNull, alg)` handles both the null-means-default rule and the exception wrapping. If two consumers need the same new wiring, add one helper there instead of a private copy in each class.
- When code in `org.jasypt.crypto` reads ambient configuration (system properties, environment variables, classpath resources, the context class loader, `ServiceLoader`), catch `SecurityException` and treat the source as absent, so the next precedence level applies. Do not catch broader exceptions that way: misconfiguration must still fail with `EncryptionInitializationException`.
- Add a test that uses `RecordingCryptoProvider` to prove the routing. Generators of the same kind share a test fixture: extend `AbstractRandomGeneratorCryptoProviderTest`, or create a similar abstract base, instead of copying setUp/tearDown and assertions. Remove helper accessors that no test uses.
- Put new tests in the existing test class for the class under test (for example `RandomIvGeneratorCryptoProviderTest`), not in a new cross-cutting test class. Put helpers needed by more than one PBE test (for example `decrypts(...)`) in `PBEEncryptorDelegationTestSupport`, and those needed by more than one digest/password test (for example `sysprop(...)`, `setProfileProperty(...)`) in `DigesterPolicyTestSupport`, rather than a private copy per test. Leave no unused imports, including in the functional-test Python files.
- Never copy a core test helper (for example `RecordingCryptoProvider`) into an integration module. Core attaches its test classes as `org.jasypt:jasypt:${project.version}:test-jar`; add that dependency with `<type>test-jar</type>` and `<scope>test</scope>` and reference the core class (`org.jasypt.crypto.RecordingCryptoProvider`, also from Spring test XML). If a module needs a new helper method, add it to the core helper. Functional-test scripts likewise reference shared constants (for example `RECORDING` in `m4cli.py`) instead of repeating class names.
- When a precedence rule applies to both encryptors and digesters (element attribute > config bean > profile, element `crypto-provider` > config `crypto-provider`, and the like), test it for both kinds, not just one. Prove which provider served the request by checking the algorithms recorded on each `RecordingCryptoProvider` (the winner recorded them, the loser recorded none).
- When a wrapper needs a profile value that its delegate also resolves (for example `StandardStringDigester` needs `outputType` while its `StandardByteDigester` needs the rest), resolve the profile once and hand it to the delegate (`initialize(profile)`). Set the wrapper's own fields before the delegate is marked initialized, because `isInitialized()` is checked without locking.
- When internal helper instances (pool clones, legacy encryptors) must mirror an object's configuration, copy it in one shared private method and override only what differs. If a helper instance holds sensitive state longer than before (for example a password `char[]` until lazy initialization), document it in the class Javadoc.

### Rationale

Crypto-agility depends on a single choke point. Any direct JCA call bypasses provider swaps and policy configuration.
