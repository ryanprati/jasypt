# Jasypt Crypto-Agility Refactoring

> Project Spec (approved). Repository: `jasypt` (modified in place). Migration axis: hard-coded JCA calls and algorithm literals at each call site → central `CryptoProvider` SPI with configuration-driven algorithm profiles.

## Overview

This project refactors the Jasypt Java encryption library (`jasypt` repo, version 1.9.4-SNAPSHOT) from hard-coded JCA calls and algorithm literals at each call site to one central, swappable crypto provider with algorithms chosen by configuration. The goal is crypto-agility: a later move to stronger or post-quantum-ready algorithms and providers should be a configuration change, not a rewrite.

Jasypt is a library, not an application. The core `jasypt` module does all the cryptographic work: password-based encryption (PBE) through `javax.crypto.Cipher`/`SecretKeyFactory`, salted iterated hashing through `java.security.MessageDigest`, and salt/IV generation through `java.security.SecureRandom`. Sixteen other modules (Spring 2/3/3.1/4, Hibernate 3/4/5, Spring Security 2/3/4, Acegi, Wicket 1.3/1.5, three demo web apps and a distribution module) only delegate to the core encryptors and digesters. Right now algorithm names, iteration counts and salt sizes are string or integer literals spread across about 20 classes, and the JCA lookups are copied in four classes.

The work has three parts: (1) a complete, committed **cryptographic inventory** that flags weak algorithms (decision 1); (2) a central **`CryptoProvider` SPI plus a `CryptoPolicy` of named algorithm profiles** that every crypto operation goes through, with a build-time guard against bypassing it (decisions 2, 3, 4, 6); (3) **strict behavioral compatibility**. Default algorithms do not change, and outputs produced before the change must still decrypt or verify afterwards. Golden-vector tests prove this (decisions 5, 8).

## Tech Stack

- **Language:** Java, kept at the current source/target level (1.6 for core). No language or framework upgrade (decision 7).
- **Build:** Apache Maven 3.9.x, one POM per module (no aggregator), built with **JDK 8 (Eclipse Temurin 8u)** (decision 7). OpenJDK/Temurin is GPLv2 with Classpath Exception. That is fine for build and runtime use and does not affect jasypt's Apache-2.0 license.
- **Crypto:** JCA/JCE (SunJCE default provider) behind the new `org.jasypt.crypto.CryptoProvider` SPI (decisions 2, 4). Bouncy Castle `bcprov-jdk12:140` is kept as a test-scope alternative provider (Bouncy Castle License, which is MIT-style and permissive).
- **Existing runtime dependencies (unchanged):** ICU4J 67.1 (optional; Unicode/ICU License, permissive), servlet-api 2.4 (provided), commons-lang 2.1 (test).
- **Static enforcement:** `de.thetaphi:forbiddenapis` 3.x Maven plugin (Apache-2.0) (decision 6).
- **Tests:** JUnit 3.8.1, unchanged (decision 8). JUnit 3.8.1 is under the **Common Public License 1.0**, a weak copyleft license that applies only to modifications of JUnit itself. It is already used, is test-scope only and is not redistributed.

## Environment Setup

- Install Temurin JDK 8 and Maven 3.9.x.
- There is no aggregator POM. Build and test in dependency order: `cd jasypt && mvn clean install`, then each integration module (`jasypt-spring2`, `jasypt-spring3`, `jasypt-spring31`, `jasypt-spring4`, `jasypt-hibernate3/4/5`, `jasypt-springsecurity2/3/4`, `jasypt-acegisecurity`, `jasypt-wicket13/15`) with `mvn clean install` against the freshly installed `1.9.4-SNAPSHOT`. A local, optional aggregator `pom.xml` can make CI easier.
- No database or external service is needed. Hibernate module tests use embedded databases declared in their own POMs.
- Optional runtime configuration file: `jasypt-crypto.properties` on the classpath, or at the path given by `-Djasypt.crypto.config=...` (decision 3).

## Requirements

### Cryptographic Inventory (summary)

The full inventory goes into `jasypt/docs/crypto-inventory.md` (decision 1). The table below is the baseline found during analysis. Paths are relative to the repo root.

| # | File:line | Operation | Algorithm / mode | Library / provider | Sizes / iterations | Weak? |
|---|---|---|---|---|---|---|
| 1 | `jasypt/src/main/java/org/jasypt/encryption/pbe/StandardPBEByteEncryptor.java:140-158` | PBE defaults | `PBEWithMD5AndDES` | — | 1000 it, 8 B salt, 16 B IV size, `NoIvGenerator` default (l.706) | **MD5 + DES (56-bit), no IV** |
| 2 | same file `:723-767` | Key derivation (`PBEKeySpec`, `SecretKeyFactory.getInstance`) and `Cipher.getInstance` ×2 in 3 branches (Provider object / provider name / default) | configurable | JCA (SunJCE default) | — | depends on config |
| 3 | same file `:802`, `:1183-1188` | `PBEParameterSpec` (fixed salt / per-message salt, `IvParameterSpec` via reflection for Java 8 AES PBE) | — | JCA | iterations from config | — |
| 4 | same file `:806-808`, `:945`, `:963-965`, `:1139-1153` | `Cipher.init`/`doFinal` encrypt/decrypt; output = salt‖[iv]‖ciphertext | — | JCA | — | — |
| 5 | `jasypt/src/main/java/org/jasypt/digest/StandardByteDigester.java:173-181` | Digest defaults | `MD5` | — | 1000 it, 8 B salt | **MD5** |
| 6 | same file `:800-813` | `MessageDigest.getInstance` (3 branches) | configurable | JCA | — | — |
| 7 | same file `:942-978` | Iterated salted hashing (salt‖msg or msg‖salt, then rehash N-1 times) | — | JCA | — | — |
| 8 | `jasypt/src/main/java/org/jasypt/salt/RandomSaltGenerator.java:52,76` | RNG for salts | `SHA1PRNG` | JCA `SecureRandom` | — | **SHA1PRNG (deprecated choice)** |
| 9 | `jasypt/src/main/java/org/jasypt/iv/RandomIvGenerator.java:51,72` | RNG for IVs | `SHA1PRNG` | JCA `SecureRandom` | — | **SHA1PRNG** |
| 10 | `jasypt/src/main/java/org/jasypt/salt/ZeroSaltGenerator.java`, `FixedStringSaltGenerator.java`, `StringFixedSaltGenerator.java`, `ByteArrayFixedSaltGenerator.java`, `FixedByteArraySaltGenerator.java`; `iv/StringFixedIvGenerator.java`, `ByteArrayFixedIvGenerator.java`, `NoIvGenerator.java` | Zero or fixed salts/IVs (user-supplied) | — | — | — | **Weak if used** |
| 11 | `jasypt/src/main/java/org/jasypt/util/text/BasicTextEncryptor.java:69`, `util/binary/BasicBinaryEncryptor.java:70`, `util/numeric/BasicIntegerNumberEncryptor.java:71`, `util/numeric/BasicDecimalNumberEncryptor.java:71` | Hard-coded PBE algorithm | `PBEWithMD5AndDES` | — | 1000 it | **Weak** |
| 12 | `util/text/StrongTextEncryptor.java:75`, `util/binary/StrongBinaryEncryptor.java:70`, `util/numeric/StrongIntegerNumberEncryptor.java:72`, `util/numeric/StrongDecimalNumberEncryptor.java:72` | Hard-coded PBE algorithm | `PBEWithMD5AndTripleDES` | — | 1000 it | **MD5 + 3DES (deprecated)** |
| 13 | `util/text/AES256TextEncryptor.java:70-71`, `util/binary/AES256BinaryEncryptor.java:71-72`, `util/numeric/AES256IntegerNumberEncryptor.java:73-74`, `util/numeric/AES256DecimalNumberEncryptor.java:73-74` | Hard-coded PBE + random IV | `PBEWithHMACSHA512AndAES_256` (PBKDF2-HMAC-SHA512, AES-256-CBC) | JCA (Java 8+) | 1000 it, 16 B IV | Acceptable; low iteration count |
| 14 | `util/digest/Digester.java:64,85-134` | Plain hash | `MD5` default | JCA | 1 it, 0 salt | **MD5, unsalted** |
| 15 | `util/password/BasicPasswordEncryptor.java:67` | Password hash | `MD5` (digester default) | JCA | 1000 it, 8 B salt | **MD5** |
| 16 | `util/password/StrongPasswordEncryptor.java:69-71` | Password hash | `SHA-256` | JCA | 100000 it, 16 B salt | OK (not a memory-hard KDF) |
| 17 | `util/password/ConfigurablePasswordEncryptor.java:201-205` | Password hash (plain-digest toggle) | user-set, default MD5 | JCA | 1/0 or 1000/8 | **MD5 default** |
| 18 | `util/password/rfc2307/RFC2307MD5PasswordEncryptor.java:63-65`, `RFC2307SMD5PasswordEncryptor.java:66-68`, `RFC2307SHAPasswordEncryptor.java:63-65`, `RFC2307SSHAPasswordEncryptor.java:66-68` | LDAP password hashes | MD5 / SHA-1 | JCA | 1 it, 0 or 8 B salt | **MD5/SHA-1, single iteration** (format-mandated) |
| 19 | `jasypt/src/main/java/org/jasypt/registry/AlgorithmRegistry.java:60-75` | Algorithm enumeration (`Security.getAlgorithms`) | — | JCA | — | — |
| 20 | `jasypt-springsecurity3/.../rememberme/TokenBasedRememberMeServices.java:148`, `jasypt-springsecurity4/.../rememberme/TokenBasedRememberMeServices.java:153` | Remember-me token signature (digest of expiry:user:password) | from injected `StringDigester` | core | — | Hash-based, not an HMAC |
| 21 | `jasypt-springsecurity{2,3,4}/**/PBEPasswordEncoder.java` (e.g. springsecurity4 `:220`) and `**/PasswordEncoder.java` (e.g. springsecurity4 `:203`) | Default fallbacks `new BasicTextEncryptor()` / `new BasicPasswordEncryptor()` | PBEWithMD5AndDES / MD5 | core | — | **Weak defaults (reversible password storage)** |
| 22 | `jasypt-spring{3,31,4}-testapp/src/main/java/.../Index.java` (e.g. spring4 `:107-110`, `:134`), `jasypt-spring4-testapp/src/main/webapp/WEB-INF/spring-servlet.xml:21-31` | Demo config | PBEWithMD5AndTripleDES (20/30 it), SHA-1 | core | — | **Hard-coded passwords `jasypt`, `something!`, `jasyptIsGreat`** |
| 23 | `jasypt/src/main/java/org/jasypt/web/pbeconfig/WebPBEInitializer.java:44` (javadoc) and test classes | Examples and test passwords | various | — | — | Hard-coded passwords in tests and docs (acceptable) |

There are no signing, MAC (`Mac`), asymmetric (RSA/EC), `KeyGenerator` or `java.util.Random` uses anywhere in the code. The Wicket, Hibernate and Spring modules have no direct JCA calls.

### Design Decisions

#### 1. Committed crypto inventory with weakness flags
The inventory lives at `jasypt/docs/crypto-inventory.md`. It has the columns shown above, plus a "routes through" column that, once the refactor is done, names the `CryptoPolicy` profile and `CryptoProvider` method that now serves each call site. Weak algorithms are documented and flagged, and their defaults stay as they are. A CycloneDX CBOM export is an optional later step.

#### 2. `CryptoProvider` SPI inside the core artifact
- New package `org.jasypt.crypto` in the `jasypt` module, with `CryptoProvider`, `JcaCryptoProvider`, `CryptoProviders`, `CryptoPolicy` and `AlgorithmProfile`.
- `CryptoProvider` methods: `Cipher getCipher(String alg, ProviderRef p)`, `SecretKeyFactory getSecretKeyFactory(String alg, ProviderRef p)`, `MessageDigest getMessageDigest(String alg, ProviderRef p)`, `SecureRandom getSecureRandom(String alg)`, `AlgorithmParameterSpec createPBEParameterSpec(byte[] salt, int iterations, byte[] ivOrNull)`, `Set getAlgorithms(String serviceType)`. `ProviderRef` wraps the existing `java.security.Provider` or provider-name options so that `setProvider`/`setProviderName` keep working.
- `JcaCryptoProvider` reproduces the current logic exactly, including the reflection-based `PBEParameterSpec(salt, it, IvParameterSpec)` construction (`StandardPBEByteEncryptor.java:1183`) needed for Java 6 source compatibility. It also keeps the same exception translation (`EncryptionInitializationException`, `NoSuchAlgorithmException` handling in `StandardByteDigester`).
- The only consumers are `StandardPBEByteEncryptor`, `StandardByteDigester`, `RandomSaltGenerator`, `RandomIvGenerator` and `AlgorithmRegistry`. Every other class (String/BigInteger/BigDecimal/Pooled variants, util classes, integrations) already delegates to these.
- Code must stay Java 6 compatible: no lambdas, generics are allowed, no `java.util.function`.

#### 3. Named algorithm profiles via `CryptoPolicy`
- Each profile holds: algorithm, iterations, salt size, IV generator type and size, secure-random algorithm, legacy list and output type. The built-in defaults copy the current constants exactly (see the inventory rows 1, 5, 8, 11–18).
- Hard-coded literals in the util classes are replaced by profile lookups. For example, `BasicTextEncryptor` uses `CryptoPolicy.get("pbe.basic")`, and `RFC2307SSHAPasswordEncryptor` uses `password.rfc2307.ssha`.
- Precedence, from highest to lowest: explicit setter or `PBEConfig`/`DigesterConfig` value > system property `jasypt.crypto.<profile>.<key>` > environment variable `JASYPT_CRYPTO_<PROFILE>_<KEY>` > `jasypt-crypto.properties` > built-in default. Code that sets algorithms explicitly therefore behaves exactly as before.
- The public constants (`StandardPBEByteEncryptor.DEFAULT_ALGORITHM`, `StandardByteDigester.DEFAULT_ALGORITHM`, `RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM`, and others) stay for binary compatibility, documented as "built-in default of profile X".
- RFC2307 profiles must reject algorithm overrides that would break the LDAP `{MD5}`/`{SHA}` prefix contract, or document them as "format-bound".

#### 4. Provider resolution and per-instance override
- `CryptoProviders.getDefault()` resolves the provider once, in this order: programmatic `setDefault` > `-Djasypt.crypto.provider=<FQCN>` > `ServiceLoader` > `JcaCryptoProvider`. Resolution is lazy and thread-safe (double-checked init on a volatile field).
- `setCryptoProvider(CryptoProvider)` is added to the Standard encryptors and digesters and propagated by their Pooled counterparts. New optional interfaces `CryptoProviderAwarePBEConfig` and `CryptoProviderAwareDigesterConfig` add the provider to configs without breaking existing `PBEConfig` implementers.
- The provider is called only during `initialize()`. Cipher and digest instances keep their current per-instance lifecycle and synchronization, so threading behavior does not change.

#### 5. Unchanged formats with an optional legacy fallback
- Byte layouts, Base64/hex output types, the `invertPositionOf*` flags and the Unicode normalization flags stay unchanged.
- Each profile gets an optional `legacy` list, empty by default. It is tried only by `decrypt()`/`matches()` after the primary attempt fails, so rotating `pbe.default` to AES later will not orphan existing ciphertexts.
- A self-describing envelope format is deferred. If it is introduced later, it must be opt-in.

#### 6. Build-time guard against bypassing the provider
`forbiddenapis` (Apache-2.0) runs at `verify` in `jasypt` and in every integration module. Its signatures file is `jasypt/src/build/crypto-signatures.txt`, and only `org.jasypt.crypto` is exempt. The plugin version must support running on JDK 8. The 3.x line does.

#### 7. Toolchain held constant
Build with JDK 8 and Maven 3.9.x. `source/target`, Spring, Hibernate, Wicket and Spring Security versions do not change (Spring 2.5–4.0, Hibernate 3/4/5.2.5, Wicket 1.3/1.5, Spring Security 2–4). This project is a crypto refactor with an in-place `PLATFORM_API` change and no build-tool or framework migration, so the codebase must compile and pass tests after every incremental step. Introduce the SPI first with `JcaCryptoProvider` only, then move the call sites one class at a time.

#### 8. Testing approach
See the Testing Strategy section below.

#### 9. Integration modules inherit agility through core
Integration modules do not call JCA directly. Their weak defaults (`new BasicTextEncryptor()`, `new BasicPasswordEncryptor()` in the springsecurity encoders) become profile-driven automatically. The Spring XML namespaces in `jasypt-spring3/31/4` (`xml/encryption/*FactoryBean`) can get additive, default-null `profile` and `crypto-provider` attributes. The demo apps keep their hard-coded passwords. These are flagged in the inventory only.

### Testing Strategy

1. **Baseline first.** Before any refactor, build the unmodified `jasypt` and integration modules with JDK 8 and record the passing test set. About 70 test classes exist: 58 in `jasypt/src/test`, the rest in spring2/3/31/4 and hibernate3/4/5. This set must stay green after every step, with no test edits other than additions.
2. **Golden vectors (backward compatibility).** Write a one-off generator run against the unmodified code. Store its output under `jasypt/src/test/resources/golden/`:
   - Deterministic vectors: use `FixedStringSaltGenerator`/`StringFixedIvGenerator` for every PBE algorithm already tested (PBEWithMD5AndDES, PBEWithMD5AndTripleDES, PBEWithSHA1AndDESede, PBEWithSHA1AndRC2_40, PBEWithHMACSHA512AndAES_256, Bouncy Castle via provider and provider name) and every digest configuration (MD5/SHA-1/SHA-256, iterations 1/1000/100000, salt 0/8/16, invert flags, base64/hex).
   - Non-deterministic vectors: random-salt outputs from each util class (Basic/Strong/AES256 text/binary/integer/decimal, Basic/Strong/Configurable/RFC2307 password encryptors, `Digester`). After the refactor these must still `decrypt()`/`matches()` to the stored plaintext.
   - The existing `StandardPBEStringEncryptor*BackwardsCompatibilityTest` and `StandardStringDigesterBackwardsCompatibilityTest` are kept as additional evidence.
3. **Policy tests.** Built-in profile values must equal the legacy `DEFAULT_*` constants and util-class literals. Precedence (setter > sysprop > env > file > default) is tested with an injectable environment and system-property source, so the JVM env does not need to be mutated.
4. **Provider-swap tests.** A `RecordingCryptoProvider` checks that every Cipher, SecretKeyFactory, MessageDigest and SecureRandom request from every util and standard class goes through the SPI. A Bouncy Castle-backed provider (existing `bcprov` test dependency) produces outputs that decrypt with the JCA provider and the other way round. The `ServiceLoader` and system-property discovery paths are also covered.
5. **Legacy-fallback tests.** With `legacy` set, data encrypted under the old algorithm still decrypts after the primary is rotated. With `legacy` empty, the exception behavior is identical to today (`EncryptionOperationNotPossibleException`).
6. **Static guard.** `forbiddenapis` failing the build counts as a test. Add a negative check that a deliberately introduced `MessageDigest.getInstance` outside `org.jasypt.crypto` is rejected.
7. **Integration modules.** Rebuild spring2/3/31/4, hibernate3/4/5, springsecurity2/3/4, acegisecurity and wicket13/15 against the new core snapshot. Their existing tests (EncryptablePropertyPlaceholderConfigurer, Hibernate encrypted types and similar) must pass unchanged.
