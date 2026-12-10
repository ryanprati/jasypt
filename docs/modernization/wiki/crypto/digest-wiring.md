# Digester and Password Encryptor Wiring

How the digesters in `org.jasypt.digest` and the util classes in `org.jasypt.util.digest` / `org.jasypt.util.password` consume the SPI and the policy described in [Crypto SPI and Policy Contracts](crypto-spi-and-policy.md). It follows the same model as [PBE Encryptor Wiring](pbe-encryptor-wiring.md). All the logic lives in `StandardByteDigester`. `StandardStringDigester` wraps one, and the Pooled digesters clone their first member.

## Profile defaults

- The profile is `digest.default` unless `setProfile` names another `digest.*` or `password.*` profile. It is resolved once, at the start of `initialize()`, and fills only algorithm, iterations, salt size and the legacy list where no setter and no `DigesterConfig` value exists. The precedence is setter > config > sysprop > env > file > built-in.
- The default salt generator is a `RandomSaltGenerator` driven by the `random.salt` profile, built on the instance provider. `random.salt` is the single authoritative source for salt generation. The digest/password profile's own `secureRandomAlgorithm` key is validated but not used; when it is configured, `CryptoPolicy` logs a WARNING (logger `org.jasypt.crypto.CryptoPolicy`, once per policy instance, profile, source and value) pointing to `jasypt.crypto.random.salt.secureRandomAlgorithm`.
- `StandardStringDigester` takes its default output type from the profile's `outputType`, below the setter and `StringDigesterConfig`. A profile without one (`digest.plain`) falls back to base64.
  - **Initialization ordering:** the String digester resolves the profile once through the byte digester (`resolveProfile()`), sets its output-type fields, and only then calls `initialize(profile)` on the byte digester. Its `isInitialized()` delegates to the byte digester and `digest()`/`matches()` check it without locking, so the String fields must be set before the byte digester reports itself initialized.
- The public `DEFAULT_*` constants remain and are documented as built-in defaults of `digest.default`.

## Per-instance CryptoProvider

- `setCryptoProvider` exists on the Standard and Pooled Byte/String digesters. Resolution is `setCryptoProvider` > `CryptoProviderAwareDigesterConfig.getCryptoProvider()` (non-null) > `CryptoProviders.getDefault()`.
- `CryptoProviderAwareDigesterConfig` is an optional extension of `DigesterConfig`. `SimpleDigesterConfig` and its subclasses implement it with a null default.
- The `MessageDigest` comes from `getMessageDigest(alg, ProviderRef.from(provider, providerName))`. The exception translation and the iterated hashing loop are unchanged.
- Pool clones and legacy digesters are configured by one private helper, `copyConfigurationTo`. They receive the profile name, the resolved provider and the resolved legacy list. Pooled `setProfile`/`setCryptoProvider` are applied to the first member before cloning.

## Legacy matching fallback

- One internal digester per `legacy` entry (`algorithm[:iterations]`, inheriting the primary's iterations when omitted). They are built lazily on the first fallback, sharing the salt size, salt generator, salt-position flags, lenient check and provider settings.
- `matches()`:
  - returns true if the primary or any legacy entry matches;
  - otherwise returns false if any attempt gave a definite false;
  - re-throws the primary's `EncryptionOperationNotPossibleException` only if every attempt failed (for example a hash length that fits no configuration).
- With an empty list, `matches()` goes straight to the primary path and its results and exceptions are unchanged. Note that a rotated algorithm with no legacy list rejects old hashes of a different length with an exception, not false, exactly as before.
- `digest()` always uses the primary.
- **Cost:** entries are tried sequentially, so a wrong password runs every legacy configuration's full iterated hash. No length-based detection is used, because it could leak timing information.
- The String and Pooled digesters inherit the fallback, because they delegate to the byte digester or clone it.

## Util classes

| Class | Profile | Notes |
|---|---|---|
| `util.digest.Digester` | `digest.plain` | Constructor algorithm/provider stay explicit setters. |
| `BasicPasswordEncryptor` | `password.basic` | Initializes in its constructor, so overrides must be set before construction. |
| `StrongPasswordEncryptor` | `password.strong` | Same as Basic. |
| `ConfigurablePasswordEncryptor` | `password.configurable` | `setPlainDigest` only records the toggle; it is applied before the first `encryptPassword`/`checkPassword`, and calling it afterwards throws `AlreadyInitializedException`. `true` sets 1 iteration / no salt explicitly, which neither the profile nor a `DigesterConfig` overrides. `false` (default) sets nothing, so a `DigesterConfig` or the profile supplies iterations and salt size at `initialize()`. |
| `RFC2307{MD5,SMD5,SHA,SSHA}PasswordEncryptor` | `password.rfc2307.*` | Format-bound (see below). |

## Format-bound RFC2307 profiles

- The RFC2307 encryptors take algorithm, iterations and salt size only from their format-bound profiles. Prefix, salt-position flags and the lenient check stay explicit.
- A differing policy override of `algorithm`, `iterations`, `saltSizeBytes` or `outputType` makes `CryptoPolicy.get()` throw `EncryptionInitializationException` during `initialize()`, so the first `encryptPassword`/`checkPassword` fails. The check applies even if a programmatic setter supplies the value.
- Only the global CryptoProvider and the `legacy` list remain configurable. The programmatic setters (`setSaltSizeBytes`, `setStringOutputType`) still work as before.

## Tests that prove the wiring

These are in `jasypt/src/test/java/org/jasypt/`:

- `digest/DigestersCryptoProviderRoutingTest`: data-driven over every digester and password encryptor and all injection routes.
- `digest/BouncyCastleDigestInteroperabilityTest`: BC digests equal JCA digests for MD5, SHA-1 and SHA-256.
- `util/password/PasswordLegacyFallbackGoldenVectorTest`: rotation against the golden hashes.
- `util/password/rfc2307/RFC2307PasswordEncryptorPolicyTest`: format-bound rejection.
- Shared fixture: `digest/DigesterPolicyTestSupport`.
