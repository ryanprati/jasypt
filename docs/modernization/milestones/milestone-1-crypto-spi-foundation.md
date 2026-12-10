# Milestone 1: Crypto SPI Foundation, Baseline and Golden Vectors

Status: merged (pull request #2 into `morph-main`). Depends on: none.

## Overview

This milestone sets up the toolchain, records the behavioral baseline, freezes golden vectors from the **unmodified** code, writes the cryptographic inventory, and adds the new `org.jasypt.crypto` SPI package with its configuration-driven `CryptoPolicy`. The milestone's "real feature" is end-to-end routing of the three smallest crypto consumers through the SPI: `RandomSaltGenerator`, `RandomIvGenerator` and `AlgorithmRegistry`. That routing is visible by running the existing CLI (`listAlgorithms`, `encrypt`, `digest`) from the built jar.

The order inside this milestone is mandatory:

1. **Toolchain and baseline (spec decision 7, Testing Strategy 1).** Provision Eclipse Temurin JDK 8 and Maven 3.9.x. Add an optional local aggregator `pom.xml` at the repo root that lists `jasypt` first, then the integration modules. Build the unmodified core and every integration module (`jasypt-spring2/3/31/4`, `jasypt-hibernate3/4/5`, `jasypt-springsecurity2/3/4`, `jasypt-acegisecurity`, `jasypt-wicket13/15`) against the installed `1.9.4-SNAPSHOT`. Record the passing test set (about 70 classes) in `jasypt/docs/baseline-tests.md`, or as a committed surefire summary. If `maven-gpg-plugin`, `maven-javadoc-plugin` or release plugins block `install`, skip them with command-line properties (for example `-Dgpg.skip`). Do not change the POMs for this. Record any module that cannot build on JDK 8 for environmental reasons (unreachable legacy repositories, for example) as a baseline fact. Do not "fix" it with version bumps, which spec decision 7 forbids.
2. **Golden vectors (Testing Strategy 2, spec decision 5).** Generate the vectors before any production class changes. Write a one-off generator as a test-scope class, such as `org.jasypt.golden.GoldenVectorGenerator`, run it against the unmodified code, and commit its output under `jasypt/src/test/resources/golden/`.
   - Deterministic vectors use `FixedStringSaltGenerator`/`StringFixedIvGenerator`. They cover PBEWithMD5AndDES, PBEWithMD5AndTripleDES, PBEWithSHA1AndDESede, PBEWithSHA1AndRC2_40 and PBEWithHMACSHA512AndAES_256, and Bouncy Castle by provider object and by provider name. Each is covered for the byte, String (base64 and hex), BigInteger and BigDecimal encryptors.
   - Digest vectors cover MD5, SHA-1 and SHA-256, iterations 1, 1000 and 100000, salt sizes 0, 8 and 16, the invert flags, and base64 and hex output.
   - Non-deterministic vectors are random-salt outputs from every util class: Basic, Strong and AES256 text/binary/integer/decimal; the Basic, Strong, Configurable and RFC2307 MD5/SMD5/SHA/SSHA password encryptors; and `Digester`.
   - Add a `GoldenVectorCompatibilityTest`, plain JUnit 3.8.1, that replays every vector. Deterministic vectors must match byte-for-byte. Random-salt vectors must `decrypt()`/`matches()` to the stored plaintext. The test passes against the unmodified code and becomes the regression gate for Milestones 2–4.
3. **Crypto inventory (spec decision 1).** Write `jasypt/docs/crypto-inventory.md` with all 23 rows of the spec's baseline table: file:line, operation, algorithm/mode, library/provider, sizes/iterations and weakness flag. Add an empty or "pending" **routes through** column. Milestones 2–4 fill it in, and Milestone 4 finalizes it. Include the explicit statement that there is no Mac, asymmetric, KeyGenerator or `java.util.Random` usage. Flag the demo-app hard-coded passwords in the inventory only, as spec decision 9 requires.
4. **SPI package (spec decisions 2, 3, 4).** Add the `org.jasypt.crypto` package (Java 6 source level, no lambdas):
   - `CryptoProvider`, with exactly the spec's method set: `getCipher`, `getSecretKeyFactory`, `getMessageDigest`, `getSecureRandom`, `createPBEParameterSpec`, `getAlgorithms`.
   - `ProviderRef`, which wraps a `java.security.Provider` object, a provider name, or "default".
   - `JcaCryptoProvider`, which reproduces today's three-branch lookup logic. It also reproduces the reflective `PBEParameterSpec(salt, iterations, IvParameterSpec)` construction from `StandardPBEByteEncryptor.java:1183-1188`, the `Security.getAlgorithms` enumeration from `AlgorithmRegistry`, and the current exception types.
   - `CryptoProviders`, which resolves the default provider lazily with double-checked locking on a volatile field. Order: `setDefault` > `-Djasypt.crypto.provider=<FQCN>` > `ServiceLoader` (`META-INF/services/org.jasypt.crypto.CryptoProvider`) > `JcaCryptoProvider`. Use `java.util.ServiceLoader`, which is available since Java 6.
   - `AlgorithmProfile`, a value object with these fields: algorithm, iterations, salt size, IV generator type/size, secure-random algorithm, legacy list (empty by default), and output type.
   - `CryptoPolicy`, with `get(profileName)`. It resolves keys with this precedence: system property `jasypt.crypto.<profile>.<key>` > environment variable `JASYPT_CRYPTO_<PROFILE>_<KEY>` > `jasypt-crypto.properties` (classpath, or the path in `-Djasypt.crypto.config`) > built-in default. Explicit setter or config precedence is enforced at the consumer side by Milestones 2 and 3. The environment and system-property sources are injectable for tests.
   - All built-in profiles, defined here so Milestones 2 and 3 only consume them:
     - `pbe.default`, `pbe.basic`, `pbe.strong`, `pbe.aes256`
     - `digest.default`, `digest.plain` (util `Digester`)
     - `password.basic`, `password.strong`, `password.configurable`
     - `password.rfc2307.md5`, `password.rfc2307.smd5`, `password.rfc2307.sha`, `password.rfc2307.ssha` (marked format-bound)
     - `random.salt`, `random.iv`

     Each built-in value copies the current constant exactly (inventory rows 1, 5, 8, 9, 11–18).
5. **First consumers (the foundation feature).** Route `RandomSaltGenerator` and `RandomIvGenerator` through `CryptoProviders.getDefault().getSecureRandom(...)`, with the default algorithm from the `random.salt` and `random.iv` profiles. An explicit constructor argument still wins. Add `setCryptoProvider` to both classes. Route `AlgorithmRegistry` through `getAlgorithms`. Keep the public constants (`DEFAULT_SECURE_RANDOM_ALGORITHM`) and document them as "built-in default of profile X".

## Design Decisions

1. **Shape of the policy key namespace and profile-to-class mapping**

   **Context**: The spec fixes the precedence order and the sources. It does not fix the exact key names (`algorithm`, `iterations`, `saltSizeBytes`, `ivGenerator`, `ivSizeBytes`, `secureRandomAlgorithm`, `legacy`, `outputType`), how dotted profile names map to environment variables (`password.rfc2307.ssha` → `JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_ALGORITHM`), or how the legacy list is encoded. Every later milestone and the user-facing documentation depend on this vocabulary.

   Potential approaches:
   1. Fixed camelCase key set with dots and hyphens upper-cased to underscores for environment variables, and the legacy list encoded as comma-separated `algorithm[:iterations]` entries.
   2. Key set mirroring the existing `PBEConfig`/`DigesterConfig` getter names, so documentation maps one-to-one onto existing setters.
   3. One key per profile pointing at a nested sub-profile, for example `legacy.0.algorithm`.

   **Impact**: Defines the configuration contract consumed by Milestones 2, 3 and 4 and documented in the inventory. Changing it later breaks user configuration files.

2. **Where the policy is snapshotted**

   **Context**: `CryptoPolicy` can re-read sources on every `get()` or cache them. The spec says the provider is consulted only during `initialize()`, so lookups are not on the hot path. Tests still need to reset the policy.

   Potential approaches:
   1. Resolve on every `get()`, with a cached properties file and a package-private `reset()` for tests.
   2. Lazily snapshot all profiles once, using the same double-checked pattern as `CryptoProviders`.
   3. Immutable `CryptoPolicy` instances created through a builder from explicit sources, plus a static default instance.

   **Impact**: Affects test isolation in every later milestone, and whether sysprop changes after startup take effect.

3. **ProviderRef and exception translation boundary**

   **Context**: Today `StandardPBEByteEncryptor` wraps lookup failures in `EncryptionInitializationException`, while `StandardByteDigester` maps `NoSuchAlgorithmException` differently. The SPI either keeps checked JCA exceptions, so callers translate as they do now, or translates them itself.

   Potential approaches:
   1. SPI methods declare the JCA checked exceptions (`NoSuchAlgorithmException`, `NoSuchPaddingException`, `NoSuchProviderException`), and the consumer classes keep their existing translation code unchanged.
   2. SPI methods throw `EncryptionInitializationException` directly, and the digester-specific mapping moves into the provider.

   **Impact**: Approach 1 minimizes behavior risk in Milestones 2 and 3 because exception messages and types stay byte-identical. It also lets third-party providers behave like JCA.

## Interdependencies with Future Milestones
- Milestone 2 consumes `CryptoProvider`, `ProviderRef`, `CryptoProviders`, `CryptoPolicy` (`pbe.*` profiles) and the PBE golden vectors.
- Milestone 3 consumes the same SPI with the `digest.*` and `password.*` profiles and the digest and password golden vectors.
- Milestone 4 consumes the full SPI, the inventory document and the local aggregator POM.

## Dependencies on Previous Milestones
None. This is the foundation milestone.

## Risks
- **Golden vectors captured after a production change** (High): Generate and commit the vectors in a separate first commit, before any `org.jasypt.crypto` code exists. The compatibility test must pass on that commit.
- **Compilation break** (Medium): The SPI is purely additive. The only modified production classes are `RandomSaltGenerator`, `RandomIvGenerator` and `AlgorithmRegistry`, and they keep every public constructor, constant and method signature. Run `mvn install` for core and all integration modules at the end of the milestone.
- **Legacy Maven repositories or plugins unavailable on JDK 8 / Maven 3.9** (Medium): Spring 2.5, Hibernate 3 and Wicket 1.3 artifacts may need HTTPS mirrors, and Maven 3.9 blocks HTTP repositories. Use settings-level mirrors or command-line skips, not dependency version changes. Document any residual failure in the baseline.
- **Java 6 source level** (Medium): `ServiceLoader` exists in Java 6, but `String.join`, try-with-resources and diamond operators do not. The compiler at `-source 1.6` catches these, so build with JDK 8 at `source/target 1.6`.
- **SHA1PRNG lookup behavior** (Low): `JcaCryptoProvider.getSecureRandom("SHA1PRNG")` must call `SecureRandom.getInstance` exactly as today, with no fallback to `new SecureRandom()`.

## Scope
- Core SPI package (about 7 classes), policy, three migrated consumers, golden-vector generator and test, inventory and baseline docs, policy and provider-resolution tests (precedence with injectable sources, ServiceLoader and sysprop discovery, built-in profile values equal legacy constants).

## API Exports
- **`org.jasypt.crypto.CryptoProvider` / `ProviderRef`**: the SPI through which every Cipher, SecretKeyFactory, MessageDigest, SecureRandom, PBE parameter spec and algorithm enumeration request is served. Consumed by: 2, 3, 4.
- **`org.jasypt.crypto.JcaCryptoProvider`**: default implementation that keeps current behavior. Consumed by: 2, 3, 4.
- **`org.jasypt.crypto.CryptoProviders`**: global default resolution (`getDefault`, `setDefault`). Consumed by: 2, 3, 4.
- **`org.jasypt.crypto.CryptoPolicy` / `AlgorithmProfile`**: named profiles with the sysprop > env > file > default precedence. Consumed by: 2, 3, 4.
- **Golden vectors and `GoldenVectorCompatibilityTest`** under `jasypt/src/test/resources/golden/`: backward-compatibility gate. Consumed by: 2, 3, 4.
- **`jasypt/docs/crypto-inventory.md`**: inventory to be completed with the "routes through" column. Consumed by: 2, 3, 4.
- **Local aggregator `pom.xml` and baseline test record**: build-everything entry point. Consumed by: 4.

## Relevant origin files
`jasypt/pom.xml`, `encryption/pbe/StandardPBEByteEncryptor.java`, `digest/StandardByteDigester.java`, `salt/`, `iv/`, `registry/AlgorithmRegistry.java`, `intf/cli/`, `intf/service/JasyptStatelessService.java`, `exceptions/`, `util/text/`, `util/binary/`, `util/numeric/`, `util/digest/Digester.java`, `util/password/`, the two `*BackwardsCompatibilityTest` classes, `jasypt-dist/src/main/bin/`, the springsecurity3/4 `TokenBasedRememberMeServices`, and the spring4 testapp sources and `spring-servlet.xml`.
