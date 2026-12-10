# Architecture Overview

## Target architecture

Jasypt stays a multi-module Maven **library** with no aggregator POM in the published build. A local aggregator POM is used for CI. The build uses JDK 8 and Maven 3.9.x, and the core keeps `source/target 1.6`. Framework versions do not change. The architectural change is in the core `jasypt` module: every cryptographic primitive now goes through one swappable SPI, and algorithm choices come from configuration.

```
util classes (Basic*/Strong*/AES256*, Digester, *PasswordEncryptor, RFC2307*)
        │  profile lookups (CryptoPolicy.get("pbe.basic") …)
        ▼
Standard*/Pooled* encryptors & digesters ── setCryptoProvider / CryptoProviderAware*Config
RandomSaltGenerator / RandomIvGenerator / AlgorithmRegistry
        │  only during initialize()
        ▼
org.jasypt.crypto.CryptoProvider  ◄── CryptoProviders.getDefault()
        │                              (setDefault > -Djasypt.crypto.provider > ServiceLoader > JCA)
        ▼
JcaCryptoProvider → JCA/JCE (SunJCE default, any java.security.Provider via ProviderRef)
```

Integration modules (Spring 2/3/3.1/4, Hibernate 3/4/5, Spring Security 2/3/4, Acegi, Wicket 1.3/1.5) never call JCA. They delegate to the core classes, so they become crypto-agile without changes of their own. The Spring 3/3.1/4 XML `encryption:` namespace adds optional `profile` and `crypto-provider` (bean reference) attributes on the encryptor and digester elements, and `crypto-provider` on `encryptor-config`/`digester-config`. The factory beans call `setProfile`/`setCryptoProvider`. The profile only supplies defaults, so explicit attributes and config beans win. A package-private `CryptoPolicyProfiles` validates the profile name and kind (`pbe.*` for encryptors, `digest.*`/`password.*` for digesters) and resolves it through `CryptoPolicy`, so an unknown, wrong-kind or misconfigured profile fails context startup. The schema location and `spring.schemas` are unchanged.

## Key components (package `org.jasypt.crypto`)

- **`CryptoProvider`**: SPI with `getCipher`, `getSecretKeyFactory`, `getMessageDigest`, `getSecureRandom`, `createPBEParameterSpec`, `getAlgorithms`.
- **`ProviderRef`**: wraps the existing `setProvider(Provider)` / `setProviderName(String)` / default options.
- **`JcaCryptoProvider`**: default implementation. It reproduces the pre-refactor JCA logic exactly, including the reflective `PBEParameterSpec` with `IvParameterSpec` construction needed for Java 8 AES PBE.
- **`CryptoProviders`**: lazy, thread-safe resolution of the global default provider.
- **`CryptoPolicy` / `AlgorithmProfile`**: named profiles. Each profile holds the algorithm, iterations, salt size, IV generator type and size, secure-random algorithm, a legacy list and the output type.
  - PBE profiles: `pbe.default`, `pbe.basic`, `pbe.strong`, `pbe.aes256`.
  - Digest profiles: `digest.default`, `digest.plain`.
  - Password profiles: `password.basic`, `password.strong`, `password.configurable`, and `password.rfc2307.{md5,smd5,sha,ssha}`. The RFC2307 profiles are format-bound.
  - Random-number profiles: `random.salt`, `random.iv`.

## Key rules

- **Configuration precedence**, from highest to lowest: explicit setter or `PBEConfig`/`DigesterConfig` value > system property `jasypt.crypto.<profile>.<key>` > environment variable `JASYPT_CRYPTO_<PROFILE>_<KEY>` > `jasypt-crypto.properties` (on the classpath, or at the path in `-Djasypt.crypto.config`) > built-in default.
- **Defaults and formats do not change.** Built-in profile values equal the existing `DEFAULT_*` constants and the util-class literals. Those public constants stay for binary compatibility. Byte layouts (salt‖[iv]‖ciphertext; salted iterated digest), output encodings, invert flags and normalization do not change. Golden vectors in `jasypt/src/test/resources/golden/`, captured from the unmodified code, enforce this.
- **Legacy fallback.** Each profile can list legacy configurations; the list is empty by default. `decrypt()`/`matches()` try them only after the primary configuration fails, which makes algorithm rotation a configuration change.
- **Lifecycle.** The provider is consulted only in `initialize()`. Per-instance cipher and digest lifecycle and synchronization do not change.
- **Bypass guard.** `forbiddenapis` runs with `jasypt/src/build/crypto-signatures.txt` at `verify` in core and every integration module. It forbids direct `Cipher`, `SecretKeyFactory`, `MessageDigest`, `SecureRandom` and `Security.getAlgorithms` lookups and direct `PBEParameterSpec` construction, everywhere except `org.jasypt.crypto`, plus `Mac`/`KeyGenerator`/`KeyPairGenerator` lookups as defense in depth. Only the core POM excludes `org/jasypt/crypto/*.class` (subpackages are not exempt). The core build attaches the file as `org.jasypt:jasypt:<version>:crypto-signatures@txt`, and the integration modules consume that artifact through `signaturesArtifacts`, so a single module also builds outside the repo layout. `build-support/crypto-guard-negative-check.sh` (lifecycle script `guard_check`) proves that the guard rejects bypasses.
- **Java 6 source compatibility.** Generics are allowed. Lambdas and `java.util.function` are not.

## Documentation artifacts

- `jasypt/docs/crypto-inventory.md`: every crypto call site, with weakness flags and the profile and provider method it routes through.
- `jasypt/docs/baseline-tests.md`: the passing test set from before the refactor. It must stay green, and tests may only be added. See [Build and Compatibility Gates](../build/build-and-compatibility-gates.md).
- Detailed SPI and policy contracts (key names, env-var mapping, exception boundary): [Crypto SPI and Policy Contracts](../crypto/crypto-spi-and-policy.md).

## Work structure

1. The SPI, policy, baseline and golden vectors come first.
2. The PBE encryption path and the digest/password path are migrated independently, in parallel.
3. The build guard, the Spring namespace attributes, cross-module verification and the final inventory come last.

The codebase compiles and passes its tests after every step.
