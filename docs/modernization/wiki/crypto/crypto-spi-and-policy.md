# Crypto SPI and Policy Contracts

This page describes the contracts of package `org.jasypt.crypto` (`jasypt/src/main/java/org/jasypt/crypto/`). For where the package sits in the overall design, see [Architecture Overview](../architecture/architecture-overview.md). The per-call-site routing lives in `jasypt/docs/crypto-inventory.md`.

## CryptoProvider exception boundary

- SPI methods declare the JCA checked exceptions (`NoSuchAlgorithmException`, `NoSuchPaddingException`, `NoSuchProviderException`) and do not translate them.
- Consumers keep their existing translation unchanged. For example, `RandomSaltGenerator` wraps failures in `EncryptionInitializationException(e)`. This keeps exception types and messages identical to the pre-SPI code, and third-party providers behave like JCA.
- `JcaCryptoProvider.getSecureRandom` calls `SecureRandom.getInstance(alg)` only. There is never a fallback to `new SecureRandom()`.
- `createPBEParameterSpec(salt, it, iv)`:
  - With a null IV it returns a plain `PBEParameterSpec`.
  - With any non-null IV, including the empty array that `NoIvGenerator` returns, it uses the reflective `PBEParameterSpec(salt, it, IvParameterSpec)` constructor and falls back silently, as the legacy encryptor did.
  - Consumers must pass the IV through unchanged.
- `ProviderRef` reproduces the legacy precedence: a `Provider` object beats a provider name, which beats the default. A null ref means default.

## Provider resolution (`CryptoProviders`)

- Resolution order: `setDefault(p)` > `-Djasypt.crypto.provider=<FQCN>` > `ServiceLoader` (`META-INF/services/org.jasypt.crypto.CryptoProvider`) > `JcaCryptoProvider`.
- The provider is resolved lazily, once, with double-checked locking on a volatile field. `setDefault(null)` and `reset()` clear it, and the next `getDefault()` resolves again.
- Classes load through the thread context class loader first, then through the defining loader.
- A misconfigured provider fails with `EncryptionInitializationException` and never silently falls back. This applies to an unknown class, a class that is not a `CryptoProvider`, an abstract class, a class without a public no-arg constructor, and a broken services entry.
- Per-instance override: a consumer that captured its primitive at construction gets a `setCryptoProvider(CryptoProvider)` method that re-obtains the primitive. Passing null reverts to the global default. This applies to `RandomSaltGenerator` and `RandomIvGenerator`, which also have `(algorithm, CryptoProvider)` constructors for consumers that create a default generator for an instance with its own provider. Encryptors resolve their provider in `initialize()` instead; see [PBE Encryptor Wiring](pbe-encryptor-wiring.md).
- `CryptoProviders.obtainSecureRandom(provider, alg)` is the shared helper for this. A null provider means `getDefault()`, and a `NoSuchAlgorithmException` is wrapped in `EncryptionInitializationException` with no fallback. Consumers call it rather than each keeping a private copy of the null-default-and-wrap logic.

## Policy key vocabulary (configuration contract)

Users depend on these names, so they must not change.

| Key | Meaning |
|---|---|
| `algorithm` | JCA algorithm name |
| `iterations` | key-obtention or hash iterations (> 0) |
| `saltSizeBytes` | salt size (>= 0) |
| `ivGenerator` | `none` or `random` |
| `ivSizeBytes` | IV size (>= 0) |
| `secureRandomAlgorithm` | SecureRandom algorithm (read by `random.salt` / `random.iv`; on `digest.*`/`password.*` profiles it is accepted but unused and logs a warning) |
| `legacy` | comma-separated `algorithm[:iterations[:ivGenerator]]` entries, empty by default. An omitted iterations component (`A::none`) inherits the primary's count; the optional `none`/`random` IV component is valid only for `pbe.*` profiles (digest/password profiles and the digester reject it) |
| `outputType` | `base64` or `hexadecimal` |

How a profile and key map to each source:

- **System property:** `jasypt.crypto.<profile>.<key>`, for example `jasypt.crypto.random.salt.secureRandomAlgorithm`.
- **Environment variable:** `JASYPT_CRYPTO_<PROFILE>_<KEY>`. In the profile name, `.` and `-` become `_`, and the camelCase key becomes UPPER_SNAKE. For example, `password.rfc2307.ssha` + `algorithm` becomes `JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_ALGORITHM`, and `pbe.default` + `saltSizeBytes` becomes `JASYPT_CRYPTO_PBE_DEFAULT_SALT_SIZE_BYTES`.
- **Properties file:** the same keys as the system properties. The file is `jasypt-crypto.properties` on the classpath, or the file at `-Djasypt.crypto.config=<path>`. If that path is set but cannot be read, the lookup fails.

Precedence is sysprop > env > file > built-in. An explicit setter or config-object value beats all of these. The consumer classes enforce that last rule: they consult the policy only when nothing was set explicitly.

Each profile reads only the keys that apply to it. For example, digest profiles ignore the IV keys, and the `random.*` profiles read only `secureRandomAlgorithm`.

## Policy evaluation semantics

- **When values are read:** sources are consulted on every `CryptoPolicy.get()`. The properties file is loaded lazily and cached per instance. `CryptoPolicy.reset()` clears the cache and the default instance, so tests can start clean.
- **Injecting sources:** `CryptoPolicy` instances can be built from injected `PropertySource`s (system properties, environment, file). Tests use this to cover precedence without mutating the JVM environment.
- **Built-in values:** these are literal copies of the legacy constants, not references to them, which avoids class-initialization cycles between consumers and the policy. Tests assert that each copy equals its constant.
- **Unknown profile names:** these throw `IllegalArgumentException`. Malformed values throw `EncryptionInitializationException`, and the message names the key and the source.

## Format-bound profiles

`password.rfc2307.{md5,smd5,sha,ssha}` are format-bound: the LDAP `{MD5}`, `{SMD5}`, `{SHA}` and `{SSHA}` prefixes fix the algorithm, iteration count, salt size and Base64 output. The policy rejects overrides of `algorithm`, `iterations`, `saltSizeBytes` and `outputType` that differ from the built-in value. Programmatic setters on the encryptor classes still work as before. The RFC2307 encryptors resolve these profiles in `initialize()`, so a rejected override fails their first use; see [Digester and Password Encryptor Wiring](digest-wiring.md).

## Restricted environments (SecurityManager)

Jasypt runs in containers that may install a `SecurityManager`. Every read of the ambient configuration treats a `SecurityException` as "this source is unavailable" and falls through to the next precedence level. It never fails initialization. This covers:

- `System.getProperty` and `System.getenv` in the policy sources and for `jasypt.crypto.provider`
- the classpath lookup of `jasypt-crypto.properties`
- the thread context class loader, falling back to the defining loader
- `ServiceLoader` discovery

Other errors still fail loudly with `EncryptionInitializationException`, as do a set-but-unreadable `jasypt.crypto.config` path and a misconfigured provider. `CryptoSecurityManagerTest` covers this behavior.
