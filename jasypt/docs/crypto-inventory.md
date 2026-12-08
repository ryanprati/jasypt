# Jasypt Cryptographic Inventory

This file lists every place where jasypt performs, configures or hard-codes a
cryptographic operation. It is the committed form of the baseline inventory in
the modernization spec (+++1+++).

- Paths are relative to the repository root. Line numbers were checked against
  the unmodified 1.9.4-SNAPSHOT sources. Footnotes mark corrections to the
  spec's baseline table.
- **Routes through** names the `CryptoPolicy` profile and `CryptoProvider`
  method that serves the call site after the refactor. `pending` means the
  call site has not been routed yet. Milestone 1 routes rows 8, 9 and 19. Milestone 2 routes rows 1-4 and 11-13.
  Milestone 3 routes rows 5-7 and 14-18 (line numbers in the "Routes through" cells of the
  Milestone 2 and 3 rows refer to the refactored sources).
  Milestones 2 and 3 fill in the remaining rows, and Milestone 4 finalizes
  the column.
- Weak defaults are documented here but intentionally **not changed**. Changing
  them would break existing ciphertexts and stored hashes (compatibility
  requirement, spec +++5+++).

## Weakness flag legend

| Flag | Meaning |
|---|---|
| **bold** | Weak or deprecated primitive, unsafe default, or hard-coded secret-like value. Kept for compatibility. |
| plain text | Acceptable today, or a weakness that depends only on caller configuration. |
| `-` | No cryptographic strength property (plumbing, parameter handling, enumeration). |

## Inventory

Abbreviations: `core/...` = `jasypt/src/main/java/org/jasypt/...`;
`SPBE` = `jasypt/src/main/java/org/jasypt/encryption/pbe/StandardPBEByteEncryptor.java`;
`SBD` = `jasypt/src/main/java/org/jasypt/digest/StandardByteDigester.java`.

| # | File:line | Operation | Algorithm / mode | Library / provider | Sizes / iterations | Weak? | Routes through |
|---|---|---|---|---|---|---|---|
| 1 | `SPBE:140-158` (constants), `:699` (default `RandomSaltGenerator`), `:706` (default `NoIvGenerator`) | PBE defaults | `PBEWithMD5AndDES` | - | 1000 it, 8 B salt, 16 B IV size, `NoIvGenerator` by default | **MD5 + DES (56-bit), no IV** | `pbe.default` profile (or the profile named by `setProfile`), resolved at the start of `initialize()` (`SPBE:834`): `algorithm`, `iterations` (only if neither a setter nor a `PBEConfig` value is present), initial `saltSizeBytes`/`ivSizeBytes` (block size still wins), `ivGenerator` (`none` -> `NoIvGenerator`, `random` -> `RandomIvGenerator`, l.940-948) and `legacy`. Default `RandomSaltGenerator` (l.931) via `random.salt` -> `CryptoProvider.getSecureRandom` |
| 2 | `SPBE:723-767` | Key derivation (`PBEKeySpec` l.723, `SecretKeyFactory.getInstance` l.733/747/761) and `Cipher.getInstance` x2 in 3 branches: `Provider` object (l.740-742), provider name (l.754-756), default (l.765-766) | configurable | JCA (SunJCE by default) | - | depends on config | `CryptoProvider.getSecretKeyFactory(alg, ProviderRef.from(provider, providerName))` (`SPBE:983`) and `CryptoProvider.getCipher(...)` x2 (l.988, l.990), on the provider from `setCryptoProvider` > `CryptoProviderAwarePBEConfig.getCryptoProvider()` > `CryptoProviders.getDefault()`; exception translation unchanged |
| 3 | `SPBE:802`, `:960`, `:1147`, `:1175-1188` [^3] | `PBEParameterSpec` with fixed salt (l.802) or per-message salt via `buildPBEParameterSpec` (l.960 encrypt, l.1147 decrypt); `IvParameterSpec` passed through the reflective Java 8 constructor (l.1181-1183), fallback without IV (l.1188) | - | JCA | iterations from config | - | `CryptoProvider.createPBEParameterSpec(salt, iterations, null)` for the fixed salt (`SPBE:1024`) and `createPBEParameterSpec(salt, iterations, iv)` per message (l.1239 encrypt, l.1483 decrypt); the reflective IV path now lives in `JcaCryptoProvider` |
| 4 | `SPBE:806-808`, `:945`, `:963-965`, `:1139-1153` | `Cipher.init`/`doFinal` for encrypt and decrypt; output = salt + [iv] + ciphertext | - | JCA | - | - | unchanged JCA `Cipher.init`/`doFinal` on the ciphers obtained in row 2 (`SPBE:1030-1032`, `:1243-1245`, `:1464`, `:1487-1490`); byte layout unchanged. `decrypt()` tries the `legacy` entries of the profile only after the primary attempt fails (`SPBE:1339`, see "Legacy decryption fallback") |
| 5 | `SBD:173-181` (constants), `:777` (default `RandomSaltGenerator`) | Digest defaults | `MD5` | - | 1000 it, 8 B salt | **MD5** | `digest.default` profile (or the `digest.*`/`password.*` profile named by `setProfile`, `SBD:755`), resolved once at the start of `initialize()` (`SBD:993`, `resolveProfile()` l.1007): `algorithm`, `iterations` and `saltSizeBytes` only where neither a setter nor a `DigesterConfig` value is present (l.1114-1123), and `legacy` (l.1124-1126). `StandardStringDigester` takes its default output type from the same resolved profile (`outputType`, `core/digest/StandardStringDigester.java:958-959`; `digest.plain` has none -> `base64`). Default `RandomSaltGenerator` (`SBD:1154-1156`) via `random.salt` -> `CryptoProvider.getSecureRandom` on the instance/config crypto provider, or on `CryptoProviders.getDefault()`. The public `DEFAULT_*` constants (l.242-256) stay as the built-in values of `digest.default` |
| 6 | `SBD:802-814` [^6] | `MessageDigest.getInstance` in 3 branches (provider object l.804, provider name l.809, default l.813) | configurable | JCA | - | - | `CryptoProvider.getMessageDigest(alg, ProviderRef.from(provider, providerName))` (`SBD:1183-1185`), on the provider from `setCryptoProvider` (l.717) > `CryptoProviderAwareDigesterConfig.getCryptoProvider()` (l.1135-1141) > `CryptoProviders.getDefault()` (l.1143); `NoSuchAlgorithmException`/`NoSuchProviderException` -> `EncryptionInitializationException` unchanged. `StandardStringDigester` (l.629, l.665) and the Pooled digesters (`core/digest/PooledByteDigester.java:387,424`, `core/digest/PooledStringDigester.java:391,433`) pass `setCryptoProvider`/`setProfile` on; every pool member gets the resolved provider, profile and legacy list |
| 7 | `SBD:942-978` | Iterated salted hashing (salt+msg or msg+salt, then rehash N-1 times) | - | JCA | - | - | unchanged iterated salted hashing on the `MessageDigest` obtained in row 6 (`SBD:1315-1354`, rehash loop l.1349-1352); byte layout unchanged. `digest()` always uses the primary configuration. `matches()` (`SBD:1424-1475`) tries the profile's `legacy` entries, in order, only after the primary configuration returns `false` or throws `EncryptionOperationNotPossibleException` (l.1437-1473; internal legacy digesters created lazily by `getLegacyDigesters()`, l.859), see "Digest legacy matching fallback" |
| 8 | `core/salt/RandomSaltGenerator.java:52,76` (`nextBytes` l.92) | RNG for salts | `SHA1PRNG` | JCA `SecureRandom` | - | **SHA1PRNG (deprecated choice)** | `random.salt` profile (`secureRandomAlgorithm`, no-arg constructor only; an explicit constructor argument wins) -> `CryptoProvider.getSecureRandom` on `CryptoProviders.getDefault()` (or the provider given to `setCryptoProvider`) |
| 9 | `core/iv/RandomIvGenerator.java:51,72` (`nextBytes` l.88) | RNG for IVs | `SHA1PRNG` | JCA `SecureRandom` | - | **SHA1PRNG** | `random.iv` profile (`secureRandomAlgorithm`, no-arg constructor only; an explicit constructor argument wins) -> `CryptoProvider.getSecureRandom` on `CryptoProviders.getDefault()` (or the provider given to `setCryptoProvider`) |
| 10 | `core/salt/ZeroSaltGenerator.java`, `core/salt/FixedStringSaltGenerator.java`, `core/salt/StringFixedSaltGenerator.java`, `core/salt/ByteArrayFixedSaltGenerator.java`, `core/salt/FixedByteArraySaltGenerator.java`; `core/iv/StringFixedIvGenerator.java`, `core/iv/ByteArrayFixedIvGenerator.java`, `core/iv/NoIvGenerator.java` | Zero or fixed salts/IVs (user-supplied) | - | - | - | **Weak if used** | n/a (pending review) |
| 11 | `core/util/text/BasicTextEncryptor.java:69`, `core/util/binary/BasicBinaryEncryptor.java:70`, `core/util/numeric/BasicIntegerNumberEncryptor.java:71`, `core/util/numeric/BasicDecimalNumberEncryptor.java:71` | Hard-coded PBE algorithm | `PBEWithMD5AndDES` | - | 1000 it | **Weak** | `pbe.basic` profile via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_BASIC)` -> rows 1-4 (global `CryptoProviders.getDefault()`) |
| 12 | `core/util/text/StrongTextEncryptor.java:75`, `core/util/binary/StrongBinaryEncryptor.java:70`, `core/util/numeric/StrongIntegerNumberEncryptor.java:72`, `core/util/numeric/StrongDecimalNumberEncryptor.java:72` | Hard-coded PBE algorithm | `PBEWithMD5AndTripleDES` | - | 1000 it | **MD5 + 3DES (deprecated)** | `pbe.strong` profile via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG)` -> rows 1-4 (global `CryptoProviders.getDefault()`) |
| 13 | `core/util/text/AES256TextEncryptor.java:70-71`, `core/util/binary/AES256BinaryEncryptor.java:71-72`, `core/util/numeric/AES256IntegerNumberEncryptor.java:73-74`, `core/util/numeric/AES256DecimalNumberEncryptor.java:73-74` | Hard-coded PBE + random IV (`new RandomIvGenerator()`) | `PBEWithHMACSHA512AndAES_256` (PBKDF2-HMAC-SHA512, AES-256-CBC) | JCA (Java 8+) | 1000 it, 8 B salt, 16 B IV | Acceptable; low iteration count | `pbe.aes256` profile (`ivGenerator=random`, `ivSizeBytes=16`) via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_AES256)` -> rows 1-4 (global `CryptoProviders.getDefault()`) |
| 14 | `core/util/digest/Digester.java:64,85-134` | Plain hash | `MD5` default | JCA | 1 it, 0 salt | **MD5, unsalted** | `digest.plain` profile via `StandardByteDigester.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN)` in every constructor (`core/util/digest/Digester.java:104,116,132,149`); the algorithm and provider constructor arguments and setters stay explicit and win over the profile -> rows 5-7 (global `CryptoProviders.getDefault()`) |
| 15 | `core/util/password/BasicPasswordEncryptor.java:67` | Password hash | `MD5` (digester default) | JCA | 1000 it, 8 B salt | **MD5** | `password.basic` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC)` (`core/util/password/BasicPasswordEncryptor.java:84`) -> rows 5-7 (global `CryptoProviders.getDefault()`); the profile's `legacy` list applies to `checkPassword()` |
| 16 | `core/util/password/StrongPasswordEncryptor.java:69-71` | Password hash | `SHA-256` | JCA | 100000 it, 16 B salt | OK (not a memory-hard KDF) | `password.strong` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG)` (`core/util/password/StrongPasswordEncryptor.java:85`) -> rows 5-7 (global `CryptoProviders.getDefault()`); the profile's `legacy` list applies to `checkPassword()` |
| 17 | `core/util/password/ConfigurablePasswordEncryptor.java:201-205` | Password hash (plain-digest toggle) | user-set, default MD5 | JCA | 1/0 (plain) or 1000/8 | **MD5 default** | `password.configurable` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE)` in the constructor (`core/util/password/ConfigurablePasswordEncryptor.java:99`). `setPlainDigest(true)` explicitly sets 1 iteration and no salt before first use (l.261-268; never overridden by the profile or a `DigesterConfig`), `setPlainDigest(false)` sets no explicit value, so a `DigesterConfig` or the `password.configurable` profile supplies the iterations and salt size when the digester initializes (the toggle is recorded by the setter and applied before first use); `setAlgorithm`/`setProvider*`/`setStringOutputType` and a `DigesterConfig` (`setConfig`, l.111; a `CryptoProviderAwareDigesterConfig` also supplies the crypto provider) win over the profile -> rows 5-7 |
| 18 | `core/util/password/rfc2307/RFC2307MD5PasswordEncryptor.java:63-65`, `RFC2307SMD5PasswordEncryptor.java:66-68`, `RFC2307SHAPasswordEncryptor.java:63-65`, `RFC2307SSHAPasswordEncryptor.java:66-68` (prefixes `{MD5}`/`{SMD5}`/`{SHA}`/`{SSHA}` at l.66/69/66/69) | LDAP password hashes | MD5 / SHA-1 | JCA | 1 it, 0 or 8 B salt | **MD5/SHA-1, single iteration** (format-mandated) | **format-bound** `password.rfc2307.md5` / `.smd5` / `.sha` / `.ssha` profiles via `StandardStringDigester.setProfile(...)` (`RFC2307MD5PasswordEncryptor.java:88`, `RFC2307SMD5PasswordEncryptor.java:92`, `RFC2307SHAPasswordEncryptor.java:88`, `RFC2307SSHAPasswordEncryptor.java:92`; prefixes l.89/93/89/93, salt position flags and lenient salt size check stay explicit setters). A policy override of `algorithm`, `iterations`, `saltSizeBytes` or `outputType` that differs from the built-in value is rejected with `EncryptionInitializationException` when the digester initializes (first `encryptPassword`/`checkPassword`; `CryptoPolicy.checkFormatBound`, `core/crypto/CryptoPolicy.java:968`). Only the `CryptoProvider` (global `CryptoProviders.getDefault()`) is swappable; `legacy` is allowed; the programmatic setters are unaffected; see "Format-bound profiles" -> rows 5-7 |
| 19 | `core/registry/AlgorithmRegistry.java:60-64`, `:80-92` [^19] | Algorithm enumeration (`Security.getAlgorithms("MessageDigest")` l.61, `Security.getAlgorithms("Cipher")` l.81, filtered to `PBE*`) | - | JCA | - | - | `CryptoProviders.getDefault().getAlgorithms("MessageDigest" / "Cipher")` (no policy profile; sorting and `PBE*` filtering unchanged) |
| 20 | `jasypt-springsecurity3/src/main/java/org/jasypt/springsecurity3/authentication/rememberme/TokenBasedRememberMeServices.java:148`, `jasypt-springsecurity3/src/main/java/org/jasypt/spring/security3/TokenBasedRememberMeServices.java:151` [^20], `jasypt-springsecurity4/src/main/java/org/jasypt/springsecurity4/authentication/rememberme/TokenBasedRememberMeServices.java:153` | Remember-me token signature (digest of expiry:user:password) | from injected `StringDigester` | core | - | Hash-based, not an HMAC | pending |
| 21 | `PBEPasswordEncoder.java` / `PasswordEncoder.java` fallbacks [^21]: `jasypt-springsecurity2/src/main/java/org/jasypt/springsecurity2/providers/encoding/` `:234` / `:217`; `jasypt-springsecurity2/src/main/java/org/jasypt/spring/security2/` `:236` / `:219`; `jasypt-springsecurity3/src/main/java/org/jasypt/springsecurity3/authentication/encoding/` `:233` / `:216`; `jasypt-springsecurity3/src/main/java/org/jasypt/spring/security3/` `:236` / `:219`; `jasypt-springsecurity4/src/main/java/org/jasypt/springsecurity4/crypto/password/` `:220` / `:203`; `jasypt-acegisecurity/src/main/java/org/jasypt/acegisecurity/` `:235` / `:218`; `jasypt-acegisecurity/src/main/java/org/jasypt/spring/security/` `:237` / `:220` | Default fallbacks `new BasicTextEncryptor()` / `new BasicPasswordEncryptor()` | PBEWithMD5AndDES / MD5 | core | - | **Weak defaults (reversible password storage)** | pending |
| 22 | `Index.java`: `jasypt-spring3-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:108-111,132`, `jasypt-spring31-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:107-110,131`, `jasypt-spring4-testapp/src/main/java/org/jasypt/spring4testapp/web/controller/Index.java:107-110,134`; `spring-servlet.xml`: `jasypt-spring{3,31,4}-testapp/src/main/webapp/WEB-INF/spring-servlet.xml:21-41` [^22] | Demo config | PBEWithMD5AndTripleDES (20/30 it), PBEWithMD5AndDES, PBEWithHMACSHA512AndAES_256, SHA-1, MD5 | core | - | **Hard-coded passwords `jasypt`, `something!`, `jasyptIsGreat` (and `leiro`)** | n/a (pending review) |
| 23 | `jasypt/src/main/java/org/jasypt/web/pbeconfig/WebPBEInitializer.java:44` (javadoc, `PBEWithMD5AndDES`; validation word `jasypt` at l.47) and test classes under `*/src/test` | Examples and test passwords | various | - | - | Hard-coded passwords in tests and docs (acceptable) | n/a (pending review) |

[^3]: Spec listed `:802`, `:1183-1188`. Added the two `buildPBEParameterSpec` call
  sites (l.960, l.1147) and widened the method range to start at its declaration (l.1175).
[^6]: Spec listed `:800-813`. The `if/else` over the three `MessageDigest.getInstance`
  branches is at l.802-814 (l.801 is the `try`).
[^19]: Spec listed `:60-75`. The two enumeration methods are `getAllDigestAlgorithms()`
  (l.60-64) and `getAllPBEAlgorithms()` (l.80-92).
[^20]: Spec listed only the springsecurity3 file in package `...springsecurity3.authentication.rememberme`
  and the springsecurity4 file. springsecurity3 also has a legacy-package copy,
  `org.jasypt.spring.security3.TokenBasedRememberMeServices` (l.151), with the same
  digest-based signature. It was added here.
[^21]: Spec gave `jasypt-springsecurity{2,3,4}/**` with springsecurity4 examples only.
  The full list also includes the legacy packages (`org.jasypt.spring.security2`,
  `org.jasypt.spring.security3`) and the `jasypt-acegisecurity` module (two packages),
  which have the same fallbacks. All lines verified.
[^22]: Spec gave `spring-servlet.xml:21-31` for spring4 only. The hard-coded demo
  passwords in all three apps are on l.21-33, and the demo algorithm settings extend
  to l.41 (`configurable-password-encryptor algorithm="SHA-1"`). The spec did not
  list the fourth demo password, `leiro` (l.33, `strong-text-encryptor`).

### Demo-app hard-coded passwords (spec +++9+++)

These are demo values for the sample web apps, not secrets. They are flagged here
only, and the code is not changed.

| File | Password(s) |
|---|---|
| `jasypt-spring3-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:108` | `jasypt` |
| `jasypt-spring31-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:107` | `jasypt` |
| `jasypt-spring4-testapp/src/main/java/org/jasypt/spring4testapp/web/controller/Index.java:107` | `jasypt` |
| `jasypt-spring3-testapp/src/main/webapp/WEB-INF/spring-servlet.xml` l.21, 24, 26, 28, 31, 33 | `jasypt`, `something!`, `jasyptIsGreat`, `leiro` |
| `jasypt-spring31-testapp/src/main/webapp/WEB-INF/spring-servlet.xml` l.21, 24, 27, 29, 31, 33 | `jasypt`, `something!`, `jasyptIsGreat`, `leiro` |
| `jasypt-spring4-testapp/src/main/webapp/WEB-INF/spring-servlet.xml` l.21, 24, 27, 29, 31, 33 | `jasypt`, `something!`, `jasyptIsGreat`, `leiro` |

Each app's `src/main/resources/some.properties` also holds a demo `ENC(...)` value
encrypted with one of these passwords.

## Absence statements (verified)

Searches covered `src/main` and `src/test` of every module, `*.java` files, and
`*.xml`/`*.properties` where relevant:

- `grep -rnE "javax\.crypto\.Mac|Mac\.getInstance|Hmac"`: no matches. There is
  **no `javax.crypto.Mac`** usage. The only HMAC is inside the JCA PBE algorithm name
  `PBEWithHMACSHA512AndAES_256`.
- `grep -rnE "KeyPairGenerator|java\.security\.Signature|Signature\.getInstance|KeyAgreement|[^t]KeyFactory|\"RSA|\"EC\"|ECDSA|\"DSA"`:
  no matches. There is **no asymmetric cryptography** (RSA/EC/DSA, `KeyPairGenerator`,
  `Signature`, `KeyFactory`, `KeyAgreement`). A looser pattern (`\bRSA`, `KeyFactory\b`)
  also matches `SecretKeyFactory` and random characters in test vectors, which are
  not asymmetric usage.
- `grep -rn "KeyGenerator"`: no matches. There is **no `KeyGenerator`** usage.
- `grep -rnE "java\.util\.Random|new Random\(|Math\.random|ThreadLocalRandom"` has
  **three matches, none in a cryptographic role**:
  - `jasypt/src/main/java/org/jasypt/commons/CommonUtils.java:274`:
    `nextRandomInt()` returns `(int)(Math.random() * Integer.MAX_VALUE)`, which is
    backed by `java.util.Random`. Its only caller is
    `jasypt/src/main/java/org/jasypt/properties/EncryptableProperties.java:79`,
    which uses it as an identity key to register the instance in
    `EncryptablePropertiesEncryptorRegistry`. This is not used for salts, IVs or keys.
  - `jasypt-hibernate5/src/test/java/org/jasypt/hibernate5/test/TestHibernateTypes.java:29,178-179`
    (test only): `new BigInteger(256, new Random())` and `Math.random()` generate
    test data.

  The spec's sentence "no `java.util.Random` usage anywhere" is therefore not literally
  true. It holds for every cryptographic path: all salt and IV randomness comes from
  `SecureRandom` (rows 8, 9).
- **The Wicket (`jasypt-wicket13/15`), Hibernate (`jasypt-hibernate3/4/5`) and Spring
  (`jasypt-spring2/3/31/4`) modules make no direct JCA calls.** No `getInstance`,
  `Security.*`, `SecureRandom`, `Cipher` or `MessageDigest` call appears in their
  `src/main`. Their only `java.security` reference is the `java.security.Provider`
  type, used for the `setProvider(...)` pass-through in the Hibernate
  `HibernatePBEStringEncryptor` and the Spring XML `EncryptorFactoryBean`/`DigesterFactoryBean`.
  The Spring Security and Acegi modules likewise delegate to core (rows 20, 21).
- Direct JCA calls in `src/test` are test-only: `MessageDigest.getInstance` in
  `jasypt/src/test/java/org/jasypt/util/digest/MessageDigesterTest.java:41,56,67`, and
  `Security.addProvider(new BouncyCastleProvider())` in the BouncyCastle*Test,
  StandardStringDigesterTest, StandardHexadecimalStringDigesterTest and
  ConfigurablePasswordEncryptorTest classes.
- All production JCA calls are in the five classes `StandardPBEByteEncryptor`,
  `StandardByteDigester`, `RandomSaltGenerator`, `RandomIvGenerator` and
  `AlgorithmRegistry` (rows 2-4, 6-9, 19).

## Legacy decryption fallback (PBE)

The `legacy` key of a `pbe.*` profile lets an algorithm be rotated without
orphaning existing ciphertexts.

- The list is empty by default. In that case `decrypt()` behaves as before and
  raises the same opaque `EncryptionOperationNotPossibleException`.
- `encrypt()` always uses the primary configuration.
- `decrypt()` tries the primary configuration first. Only if it throws
  `EncryptionOperationNotPossibleException` are the legacy entries tried, in
  order. Each entry is a lazily initialized internal `StandardPBEByteEncryptor`
  that shares the password, salt generator, IV generator, provider settings and
  `CryptoProvider` of the primary. An entry without `:iterations` uses the
  primary's iteration count.
- If every entry fails, the primary's original exception is re-thrown.
- Pooled encryptors fall back too, because every pool member is a
  `StandardPBEByteEncryptor`.
- Example rotation: `-Djasypt.crypto.pbe.default.algorithm=PBEWithMD5AndTripleDES
  -Djasypt.crypto.pbe.default.legacy=PBEWithMD5AndDES`.
- **Limitation:** the fallback triggers only on a decryption failure. PBE
  ciphertexts carry no integrity check, so a legacy ciphertext that happens to
  pass the primary cipher's padding check (about 1 in 256 for 8-byte block
  ciphers such as DES/3DES) is returned as garbage without trying the legacy
  entries. Re-encrypt data under the new algorithm as soon as practical.

## Digest legacy matching fallback

The `legacy` key of a `digest.*` or `password.*` profile lets a hashing
algorithm be rotated without orphaning stored digests and password hashes.

- The list is empty by default. In that case no legacy digester is ever
  created, and `matches()` returns the same results and throws the same
  exceptions as before.
- `digest()` (and `encryptPassword()`) always uses the primary configuration.
- `matches()` (and `checkPassword()`) tries the primary configuration first.
  Only if it returns `false` or throws `EncryptionOperationNotPossibleException`
  are the legacy entries tried, in order. Each entry is a lazily created
  internal `StandardByteDigester` that shares the salt size, salt generator,
  salt position flags, lenient salt size check, provider settings and
  `CryptoProvider` of the primary. An entry without `:iterations` uses the
  primary's iteration count.
- The first entry that matches makes the result `true`. If nothing matches:
  - the result is `false` as soon as any configuration (primary or legacy)
    returned a definite `false`. A wrong password checked against a hash that
    only a legacy configuration can parse (for example an MD5 hash after
    rotating to SHA-256, which the SHA-256 primary rejects for its length) is
    therefore rejected with `false`, not with an exception;
  - the primary's `EncryptionOperationNotPossibleException` is re-thrown only
    if every configuration failed: the primary threw, and every legacy entry
    threw too or could not be initialized (for example an unknown algorithm;
    an initialization failure counts as a failure, not as `false`). This
    happens for a stored value whose length fits no configuration.
- `StandardStringDigester` (and so every util password encryptor) gets the
  fallback because it delegates to its `StandardByteDigester`. Pooled digesters
  fall back too, because every pool member receives the resolved legacy list.
- **Sequential cost:** a message that does not match, such as a wrong password,
  runs the full iterated hash of the primary configuration *and of every legacy
  configuration*. For example, a `SHA-256:100000` entry adds 100000 hash
  iterations to every failed check. Keep the list short, and remove entries once
  the stored hashes have been re-created with the primary configuration (for
  example by calling `encryptPassword()` again after a successful check).
- **No length heuristic:** the candidate configuration is not chosen from the
  digest length or any other property of the stored value. Such a shortcut
  would make the check time depend on which configuration produced a stored
  hash, which leaks timing information.
- Example rotations: `-Djasypt.crypto.password.basic.algorithm=SHA-256
  -Djasypt.crypto.password.basic.legacy=MD5`, or
  `-Djasypt.crypto.password.strong.algorithm=SHA-512
  -Djasypt.crypto.password.strong.legacy=SHA-256:100000`.

## Format-bound profiles

The `password.rfc2307.md5`, `password.rfc2307.smd5`, `password.rfc2307.sha` and
`password.rfc2307.ssha` profiles (row 18) are **format-bound**. The LDAP
`{MD5}`, `{SMD5}`, `{SHA}` and `{SSHA}` prefixes fix the digest algorithm, a
single iteration, the salt size (none, or 8 bytes) and Base64 output.

- A policy override (system property, environment variable or
  `jasypt-crypto.properties`) of `algorithm`, `iterations`, `saltSizeBytes` or
  `outputType` whose value differs from the built-in one is rejected:
  `CryptoPolicy.get()` throws `EncryptionInitializationException`, naming the
  key and its source. The RFC2307 encryptors resolve their profile when their
  digester initializes, so the first `encryptPassword()`/`checkPassword()`
  fails. Overrides are never silently ignored and never produce non-standard
  output. An override equal to the built-in value is accepted.
- Only the `CryptoProvider` is swappable, through the global default
  `CryptoProviders.getDefault()` (the RFC2307 encryptors have no
  `setCryptoProvider`). The output is unchanged.
- The `legacy` list is allowed. It only affects `checkPassword()`, never the
  output.
- The programmatic setters (`setSaltSizeBytes` on the SMD5/SSHA encryptors and
  `setStringOutputType` on all four) are explicit caller choices and keep
  working as before. Values other than the defaults produce output that does
  not follow RFC2307, at the caller's own risk.

## CryptoPolicy profiles and keys

### Key vocabulary

Each profile is described by a fixed set of camelCase keys:

| Key | Meaning | Values |
|---|---|---|
| `algorithm` | JCA PBE / digest algorithm name | any JCA name |
| `iterations` | Key-obtention iterations (PBE) or hash iterations (digest) | int |
| `saltSizeBytes` | Salt size in bytes | int |
| `ivGenerator` | IV generator type | `none` or `random`. Fixed IV generators can only be set programmatically. |
| `ivSizeBytes` | IV size in bytes | int |
| `secureRandomAlgorithm` | `SecureRandom` algorithm for salts and IVs | JCA name |
| `legacy` | Fallback algorithms tried only by `decrypt()`/`matches()` after the primary attempt fails | comma-separated `algorithm[:iterations]` entries, empty by default. Example: `PBEWithMD5AndDES:1000,PBEWithMD5AndTripleDES` |
| `outputType` | String encoding of the output | `base64` or `hexadecimal` |

### Precedence (highest first)

1. Explicit setter or `PBEConfig`/`DigesterConfig` value on the encryptor or
   digester. Consumer classes enforce this (the PBE encryptors since Milestone 2,
   the digesters in Milestone 3), so code that sets
   algorithms explicitly behaves exactly as before.
2. System property `jasypt.crypto.<profile>.<key>`, for example
   `-Djasypt.crypto.pbe.default.saltSizeBytes=16`.
3. Environment variable `JASYPT_CRYPTO_<PROFILE>_<KEY>`.
4. `jasypt-crypto.properties`: by default the classpath resource
   `/jasypt-crypto.properties`, or the file path given by `-Djasypt.crypto.config`.
   It uses the same keys as the system properties, for example
   `jasypt.crypto.pbe.default.iterations=1000`.
5. Built-in default (tables below).

Sources are consulted on each `CryptoPolicy.get(...)`. The properties file is loaded
lazily and cached, and tests can reset it.

### Environment variable name mapping

- Profile: upper-case, with `.` and `-` replaced by `_`.
- Key: camelCase split into `UPPER_SNAKE`.
- Prefix: `JASYPT_CRYPTO_`.

| Profile / key | System property | Environment variable |
|---|---|---|
| `pbe.default` / `saltSizeBytes` | `jasypt.crypto.pbe.default.saltSizeBytes` | `JASYPT_CRYPTO_PBE_DEFAULT_SALT_SIZE_BYTES` |
| `password.rfc2307.ssha` / `algorithm` | `jasypt.crypto.password.rfc2307.ssha.algorithm` | `JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_ALGORITHM` |
| `random.salt` / `secureRandomAlgorithm` | `jasypt.crypto.random.salt.secureRandomAlgorithm` | `JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM` |
| `pbe.aes256` / `ivGenerator` | `jasypt.crypto.pbe.aes256.ivGenerator` | `JASYPT_CRYPTO_PBE_AES256_IV_GENERATOR` |

### Built-in profiles

These values are copied from the current constants and literals. `-` means the key
does not apply to the profile. `SHA1PRNG` for PBE and digest profiles is the
algorithm of the default `RandomSaltGenerator`/`RandomIvGenerator` that the
Standard classes create. `legacy` is empty for every built-in profile.

PBE profiles (`StandardPBEStringEncryptor.DEFAULT_STRING_OUTPUT_TYPE` = `base64`):

| Profile | algorithm | iterations | saltSizeBytes | ivGenerator | ivSizeBytes | secureRandomAlgorithm | outputType | Source rows / constants |
|---|---|---|---|---|---|---|---|---|
| `pbe.default` | `PBEWithMD5AndDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 1: `StandardPBEByteEncryptor.DEFAULT_ALGORITHM`, `DEFAULT_KEY_OBTENTION_ITERATIONS`, `DEFAULT_SALT_SIZE_BYTES`, `DEFAULT_IV_SIZE_BYTES`, `NoIvGenerator` (l.706) |
| `pbe.basic` | `PBEWithMD5AndDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 11: Basic{Text,Binary,IntegerNumber,DecimalNumber}Encryptor |
| `pbe.strong` | `PBEWithMD5AndTripleDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 12: Strong{Text,Binary,IntegerNumber,DecimalNumber}Encryptor |
| `pbe.aes256` | `PBEWithHMACSHA512AndAES_256` | 1000 | 8 | `random` | 16 | `SHA1PRNG` | `base64` | Row 13: AES256{Text,Binary,IntegerNumber,DecimalNumber}Encryptor |

Digest and password profiles (`StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE` = `base64`; IV keys do not apply):

| Profile | algorithm | iterations | saltSizeBytes | secureRandomAlgorithm | outputType | Source rows / constants |
|---|---|---|---|---|---|---|
| `digest.default` | `MD5` | 1000 | 8 | `SHA1PRNG` | `base64` | Rows 5-7: `StandardByteDigester.DEFAULT_ALGORITHM`, `DEFAULT_ITERATIONS`, `DEFAULT_SALT_SIZE_BYTES` |
| `digest.plain` | `MD5` | 1 | 0 | - | - (byte output) | Row 14: `Digester.DEFAULT_ALGORITHM`, `ITERATIONS`, `SALT_SIZE_BYTES` |
| `password.basic` | `MD5` | 1000 | 8 | `SHA1PRNG` | `base64` | Row 15: `BasicPasswordEncryptor` (digester defaults) |
| `password.strong` | `SHA-256` | 100000 | 16 | `SHA1PRNG` | `base64` | Row 16: `StrongPasswordEncryptor` l.69-71 |
| `password.configurable` | `MD5` | 1000 (1 with `plainDigest`) | 8 (0 with `plainDigest`) | `SHA1PRNG` | `base64` | Row 17: `ConfigurablePasswordEncryptor` l.201-205 |
| `password.rfc2307.md5` | `MD5` | 1 | 0 | - | `base64` | Row 18: `RFC2307MD5PasswordEncryptor`, prefix `{MD5}` |
| `password.rfc2307.smd5` | `MD5` | 1 | 8 | `SHA1PRNG` | `base64` | Row 18: `RFC2307SMD5PasswordEncryptor`, prefix `{SMD5}`, inverted salt positions, lenient salt size check |
| `password.rfc2307.sha` | `SHA-1` | 1 | 0 | - | `base64` | Row 18: `RFC2307SHAPasswordEncryptor`, prefix `{SHA}` |
| `password.rfc2307.ssha` | `SHA-1` | 1 | 8 | `SHA1PRNG` | `base64` | Row 18: `RFC2307SSHAPasswordEncryptor`, prefix `{SSHA}`, inverted salt positions, lenient salt size check |

The `password.rfc2307.*` profiles are **format-bound**. The LDAP `{MD5}`, `{SMD5}`,
`{SHA}` and `{SSHA}` prefixes promise a specific algorithm, a single iteration, a
specific salt size and Base64 output, so a policy override of `algorithm`,
`iterations`, `saltSizeBytes` or `outputType` that differs from the built-in value
is rejected: `CryptoPolicy.get()` throws `EncryptionInitializationException`, and
the RFC2307 encryptors fail on their first `encryptPassword()`/`checkPassword()`.
Only the `CryptoProvider` is swappable and the `legacy` list is allowed (see
"Format-bound profiles").

Random profiles:

| Profile | secureRandomAlgorithm | Source rows / constants |
|---|---|---|
| `random.salt` | `SHA1PRNG` | Row 8: `RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM` |
| `random.iv` | `SHA1PRNG` | Row 9: `RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM` |

The no-arg constructors of `RandomSaltGenerator` and `RandomIvGenerator` read
`secureRandomAlgorithm` from these profiles. An explicit constructor argument
(`new RandomSaltGenerator("NativePRNG")`) still takes precedence over the profile.
The algorithm is resolved once, at construction, and the `SecureRandom` is obtained
eagerly; an unavailable algorithm throws `EncryptionInitializationException`
(cause `NoSuchAlgorithmException`), as before, with no fallback to `new SecureRandom()`.
`random.salt` is the single authoritative source for the `SecureRandom` algorithm
of the default salt generators, for PBE encryptors, digesters and password encryptors
alike (`random.iv` likewise for IVs). The `secureRandomAlgorithm` key of the PBE,
digest and password profiles is accepted and validated but not used to generate
salts: the Standard classes create their default generators with the no-arg
constructors, which read `random.salt` / `random.iv`. When the key is configured on a
`digest.*` or `password.*` profile, `CryptoPolicy` logs a `java.util.logging` WARNING
(logger `org.jasypt.crypto.CryptoPolicy`, once per policy instance, profile, source and
value) pointing to `jasypt.crypto.random.salt.secureRandomAlgorithm` instead. Outputs
do not change. The public `DEFAULT_*` constants stay for binary
compatibility and are documented as "built-in default of profile X".

### Provider resolution

`CryptoProviders.getDefault()` resolves the `CryptoProvider` once (lazy and
thread-safe), in this order:

1. `CryptoProviders.setDefault(...)` (programmatic)
2. `-Djasypt.crypto.provider=<FQCN>`
3. `ServiceLoader`: `META-INF/services/org.jasypt.crypto.CryptoProvider`
4. `JcaCryptoProvider`, the built-in provider. It reproduces the current JCA logic
   exactly.

A per-instance `setCryptoProvider(...)` on a consumer (for example
`RandomSaltGenerator`, `RandomIvGenerator`) overrides the default for that instance.
On the random generators it re-obtains the `SecureRandom` from the given provider
with the algorithm resolved at construction; `null` reverts to
`CryptoProviders.getDefault()`.
The existing `setProvider(java.security.Provider)` / `setProviderName(String)` options
are passed to the SPI unchanged as a `ProviderRef`.
