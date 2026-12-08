# Jasypt Cryptographic Inventory

This file lists every place where jasypt performs, configures or hard-codes a
cryptographic operation, and how each one is served by the `CryptoProvider` SPI
and the `CryptoPolicy` profiles after the crypto-agility refactor. It is the
committed form of the baseline inventory in the modernization spec (+++1+++),
finalized in Milestone 4.

- Paths are relative to the repository root.
- **Line-number convention.** The two location columns use different sources,
  on purpose:
  - **"File:line"** keeps the **original baseline** lines: the unmodified
    1.9.4-SNAPSHOT sources (upstream commit `3e36dab`, before any
    modernization commit). It records where the crypto was found. Footnotes
    mark corrections to the spec's baseline table. Exception: rows 24-27
    describe code that did not exist in the baseline (new in Milestone 4), so
    their "File:line" cells use the current lines.
  - **"Routes through"** uses the **current, refactored** lines (Milestone 4
    branch). Line numbers in the other sections of this file are current lines
    too, unless they say otherwise.
  - Every reference in both columns was re-verified against the respective
    sources when the inventory was finalized (Milestone 4).
- **Routes through** names the `CryptoPolicy` profile and the `CryptoProvider`
  method that serve the call site. The column is **final**: every row is
  routed, or states why no `CryptoProvider` call exists (row 10: user-supplied
  values; rows 20-23: delegation to core, demo and documentation code).
  Milestone 1 routed rows 8, 9 and 19, Milestone 2 rows 1-4 and 11-13,
  Milestone 3 rows 5-7 and 14-18, and Milestone 4 verified rows 20-23 and added
  rows 24-27 (Spring XML attributes).
- Weak defaults are documented and flagged here but intentionally **not
  changed**. Changing them would break existing ciphertexts and stored hashes
  (compatibility requirement, spec +++5+++). Every built-in profile value equals
  the legacy constant or literal it replaces.

## Weakness flag legend

| Flag | Meaning |
|---|---|
| **bold** | Weak or deprecated primitive, unsafe default, or hard-coded secret-like value. Kept for compatibility. |
| plain text | Acceptable today, or a weakness that depends only on caller configuration. |
| `-` | No cryptographic strength property (plumbing, parameter handling, enumeration). |

## Inventory

Abbreviations: `core/...` = `jasypt/src/main/java/org/jasypt/...`;
`SPBE` = `jasypt/src/main/java/org/jasypt/encryption/pbe/StandardPBEByteEncryptor.java`;
`SBD` = `jasypt/src/main/java/org/jasypt/digest/StandardByteDigester.java`;
`xml3/31/4` = `jasypt-spring3/src/main/java/org/jasypt/spring3/xml/encryption/`,
`jasypt-spring31/src/main/java/org/jasypt/spring31/xml/encryption/` and
`jasypt-spring4/src/main/java/org/jasypt/spring4/xml/encryption/`.

| # | File:line (original baseline; rows 24-27: current) | Operation | Algorithm / mode | Library / provider | Sizes / iterations | Weak? | Routes through (current lines) |
|---|---|---|---|---|---|---|---|
| 1 | `SPBE:140-158` (constants), `:699` (default `RandomSaltGenerator`), `:706` (default `NoIvGenerator`) | PBE defaults | `PBEWithMD5AndDES` | - | 1000 it, 8 B salt, 16 B IV size, `NoIvGenerator` by default | **MD5 + DES (56-bit), no IV** | `pbe.default` profile (or the `pbe.*` profile named by `setProfile`, `SPBE:675`), resolved once at the start of `initialize()` (`SPBE:828`, `CryptoPolicy.get` l.838): `algorithm` (l.839-841, only without `setAlgorithm`), `iterations` (l.842-844; a `PBEConfig` value still wins because the config merge runs afterwards), initial `saltSizeBytes`/`ivSizeBytes` (l.845-846; the block size still wins), `legacy` (l.847-849) and `ivGenerator` (l.950-953, via `createDefaultIvGenerator`, l.1070-1078: `none` -> `NoIvGenerator`, `random` -> `RandomIvGenerator` driven by `random.iv`). Default `RandomSaltGenerator` (l.939-943; generator provider chosen at l.932-933) via `random.salt` -> `CryptoProvider.getSecureRandom`, on the instance provider when one was set, otherwise on `CryptoProviders.getDefault()`. The public `DEFAULT_*` constants stay as the built-in values of `pbe.default` |
| 2 | `SPBE:723-767` | Key derivation (`PBEKeySpec` l.723, `SecretKeyFactory.getInstance` l.733/747/761) and `Cipher.getInstance` x2 in 3 branches: `Provider` object (l.740-742), provider name (l.754-756), default (l.765-766) | configurable | JCA (SunJCE by default) | - | depends on config | `CryptoProvider.getSecretKeyFactory(alg, ProviderRef.from(provider, providerName))` (`SPBE:987-990`) and `CryptoProvider.getCipher(alg, providerRef)` x2 (l.995, l.997), on the provider resolved in `initialize()` as `setCryptoProvider` (l.639) > `CryptoProviderAwarePBEConfig.getCryptoProvider()` (l.913-923) > `CryptoProviders.getDefault()` (l.924); exception translation unchanged. The String/BigInteger/BigDecimal and Pooled encryptors pass `setCryptoProvider`/`setProfile` on (for example `core/encryption/pbe/StandardPBEStringEncryptor.java:469,500`, `core/encryption/pbe/PooledPBEStringEncryptor.java:321,353`) |
| 3 | `SPBE:802`, `:960`, `:1147`, `:1175-1188` [^3] | `PBEParameterSpec` with fixed salt (l.802) or per-message salt via `buildPBEParameterSpec` (l.960 encrypt, l.1147 decrypt); `IvParameterSpec` passed through the reflective Java 8 constructor (l.1181-1183), fallback without IV (l.1188) | - | JCA | iterations from config | - | `CryptoProvider.createPBEParameterSpec(salt, iterations, null)` for the fixed salt (`SPBE:1030-1032`) and `createPBEParameterSpec(salt, iterations, iv)` per message (l.1298-1300 encrypt, l.1542-1544 decrypt); the reflective IV path now lives in `JcaCryptoProvider` |
| 4 | `SPBE:806-808`, `:945`, `:963-965`, `:1139-1153` | `Cipher.init`/`doFinal` for encrypt and decrypt; output = salt + [iv] + ciphertext | - | JCA | - | - | unchanged JCA `Cipher.init`/`doFinal` on the ciphers obtained in row 2: fixed-salt `init` (`SPBE:1037-1040`), encrypt (fixed salt `doFinal` l.1283, per message l.1303-1305), decrypt (fixed salt `doFinal` l.1524 with the cipher reset of l.1532 after a failure, per message l.1547-1550); byte layout unchanged. `decrypt()` (l.1385) tries the `legacy` entries of the profile only after the primary attempt throws `EncryptionOperationNotPossibleException` (l.1401-1419; legacy encryptors built by `createLegacyEncryptors()`, l.1095, which gives an entry with an `ivGenerator` component its own IV generator, l.1120-1123), see "Legacy decryption fallback (PBE)" |
| 5 | `SBD:173-181` (constants), `:777` (default `RandomSaltGenerator`) | Digest defaults | `MD5` | - | 1000 it, 8 B salt | **MD5** | `digest.default` profile (or the `digest.*`/`password.*` profile named by `setProfile`, `SBD:758`), resolved once at the start of `initialize()` (`SBD:1009`, `resolveProfile()` l.1030-1032): `algorithm`, `iterations` and `saltSizeBytes` only where neither a setter nor a `DigesterConfig` value is present (l.1137-1146), and `legacy` (l.1148-1151; an entry with an `ivGenerator` component is rejected, l.1149 and in `setLegacyAlgorithms` l.785, check `validateLegacyAlgorithms` l.799-810). `StandardStringDigester` takes its default output type from the same resolved profile (`outputType`, `core/digest/StandardStringDigester.java:958-959`; `digest.plain` has none -> `base64`). Default `RandomSaltGenerator` (`SBD:1179-1181`) via `random.salt` -> `CryptoProvider.getSecureRandom` on the instance/config crypto provider, or on `CryptoProviders.getDefault()`. The public `DEFAULT_*` constants (l.245-259) stay as the built-in values of `digest.default` |
| 6 | `SBD:802-814` [^6] | `MessageDigest.getInstance` in 3 branches (provider object l.804, provider name l.809, default l.813) | configurable | JCA | - | - | `CryptoProvider.getMessageDigest(alg, ProviderRef.from(provider, providerName))` (`SBD:1208-1210`), on the provider from `setCryptoProvider` (l.720) > `CryptoProviderAwareDigesterConfig.getCryptoProvider()` (l.1157-1166) > `CryptoProviders.getDefault()` (l.1168); `NoSuchAlgorithmException`/`NoSuchProviderException` -> `EncryptionInitializationException` unchanged. `StandardStringDigester` (l.629, l.665) and the Pooled digesters (`core/digest/PooledByteDigester.java:387,424`, `core/digest/PooledStringDigester.java:391,433`) pass `setCryptoProvider`/`setProfile` on; every pool member gets the resolved provider, profile and legacy list |
| 7 | `SBD:942-978` | Iterated salted hashing (salt+msg or msg+salt, then rehash N-1 times) | - | JCA | - | - | unchanged iterated salted hashing on the `MessageDigest` obtained in row 6 (`SBD:1340-1379`, rehash loop l.1374-1377); byte layout unchanged. `digest()` always uses the primary configuration. `matches()` (`SBD:1449-1500`) tries the profile's `legacy` entries, in order, only after the primary configuration returns `false` or throws `EncryptionOperationNotPossibleException` (l.1462-1498; internal legacy digesters created lazily by `getLegacyDigesters()`, l.883), see "Digest legacy matching fallback" |
| 8 | `core/salt/RandomSaltGenerator.java:52,76` (`nextBytes` l.92) | RNG for salts | `SHA1PRNG` | JCA `SecureRandom` | - | **SHA1PRNG (deprecated choice)** | `random.salt` profile (`secureRandomAlgorithm`, read by the no-arg constructor only, `core/salt/RandomSaltGenerator.java:100-101`; an explicit constructor argument wins) -> `CryptoProvider.getSecureRandom` through `CryptoProviders.obtainSecureRandom(provider, alg)` (l.138) on `CryptoProviders.getDefault()`, or on the provider given to the `(algorithm, CryptoProvider)` constructor (l.135) or to `setCryptoProvider` (l.162-164) |
| 9 | `core/iv/RandomIvGenerator.java:51,72` (`nextBytes` l.88) | RNG for IVs | `SHA1PRNG` | JCA `SecureRandom` | - | **SHA1PRNG** | `random.iv` profile (`secureRandomAlgorithm`, no-arg constructor only, `core/iv/RandomIvGenerator.java:99-100`; an explicit constructor argument wins) -> `CryptoProvider.getSecureRandom` through `CryptoProviders.obtainSecureRandom` (l.134) on `CryptoProviders.getDefault()`, or on the provider given to the `(algorithm, CryptoProvider)` constructor (l.131) or to `setCryptoProvider` (l.158-160) |
| 10 | `core/salt/ZeroSaltGenerator.java`, `core/salt/FixedStringSaltGenerator.java`, `core/salt/StringFixedSaltGenerator.java`, `core/salt/ByteArrayFixedSaltGenerator.java`, `core/salt/FixedByteArraySaltGenerator.java`; `core/iv/StringFixedIvGenerator.java`, `core/iv/ByteArrayFixedIvGenerator.java`, `core/iv/NoIvGenerator.java` | Zero or fixed salts/IVs (user-supplied) | - | - | - | **Weak if used** | **No `CryptoProvider` call and no profile, by design.** These generators make no random draw: `ZeroSaltGenerator` returns zero bytes, the four fixed salt generators and the two fixed IV generators return the caller-supplied value, and `NoIvGenerator` returns no IV. There is no `SecureRandom` (or other primitive) to route, and their values are the caller's explicit choice. The bytes they return reach the cipher and the digest only through rows 3, 4 and 7, which route through the SPI (`createPBEParameterSpec`, `getCipher`, `getMessageDigest`). `NoIvGenerator` is still the built-in `ivGenerator=none` of `pbe.default`/`pbe.basic`/`pbe.strong` (row 1). Fixed IV generators can only be set programmatically (`ivGenerator` accepts `none`/`random`). These eight classes are the documented exemptions of `CryptoProviderSweepTest` (`EXEMPT`, `jasypt/src/test/java/org/jasypt/crypto/CryptoProviderSweepTest.java:176-186`, "requests no SecureRandom"), and forbiddenapis finds no JCA call in them |
| 11 | `core/util/text/BasicTextEncryptor.java:69`, `core/util/binary/BasicBinaryEncryptor.java:70`, `core/util/numeric/BasicIntegerNumberEncryptor.java:71`, `core/util/numeric/BasicDecimalNumberEncryptor.java:71` | Hard-coded PBE algorithm | `PBEWithMD5AndDES` | - | 1000 it | **Weak** | `pbe.basic` profile via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_BASIC)` (`core/util/text/BasicTextEncryptor.java:79`, `core/util/binary/BasicBinaryEncryptor.java:80`, `core/util/numeric/BasicIntegerNumberEncryptor.java:81`, `core/util/numeric/BasicDecimalNumberEncryptor.java:81`) -> rows 1-4 (`getSecretKeyFactory`, `getCipher`, `createPBEParameterSpec`, `getSecureRandom`; global `CryptoProviders.getDefault()`) |
| 12 | `core/util/text/StrongTextEncryptor.java:75`, `core/util/binary/StrongBinaryEncryptor.java:70`, `core/util/numeric/StrongIntegerNumberEncryptor.java:72`, `core/util/numeric/StrongDecimalNumberEncryptor.java:72` | Hard-coded PBE algorithm | `PBEWithMD5AndTripleDES` | - | 1000 it | **MD5 + 3DES (deprecated)** | `pbe.strong` profile via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG)` (`core/util/text/StrongTextEncryptor.java:85`, `core/util/binary/StrongBinaryEncryptor.java:80`, `core/util/numeric/StrongIntegerNumberEncryptor.java:82`, `core/util/numeric/StrongDecimalNumberEncryptor.java:82`) -> rows 1-4 (global `CryptoProviders.getDefault()`) |
| 13 | `core/util/text/AES256TextEncryptor.java:70-71`, `core/util/binary/AES256BinaryEncryptor.java:71-72`, `core/util/numeric/AES256IntegerNumberEncryptor.java:73-74`, `core/util/numeric/AES256DecimalNumberEncryptor.java:73-74` | Hard-coded PBE + random IV (`new RandomIvGenerator()`) | `PBEWithHMACSHA512AndAES_256` (PBKDF2-HMAC-SHA512, AES-256-CBC) | JCA (Java 8+) | 1000 it, 8 B salt, 16 B IV | Acceptable; low iteration count | `pbe.aes256` profile (`ivGenerator=random`, `ivSizeBytes=16`) via `StandardPBE*Encryptor.setProfile(CryptoPolicy.PROFILE_PBE_AES256)` (`core/util/text/AES256TextEncryptor.java:80`, `core/util/binary/AES256BinaryEncryptor.java:81`, `core/util/numeric/AES256IntegerNumberEncryptor.java:83`, `core/util/numeric/AES256DecimalNumberEncryptor.java:83`) -> rows 1-4; the IV comes from a `RandomIvGenerator` driven by `random.iv` -> `getSecureRandom` (row 9; global `CryptoProviders.getDefault()`) |
| 14 | `core/util/digest/Digester.java:64,85-134` | Plain hash | `MD5` default | JCA | 1 it, 0 salt | **MD5, unsalted** | `digest.plain` profile via `StandardByteDigester.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN)` in every constructor (`core/util/digest/Digester.java:104,116,132,149`); the algorithm and provider constructor arguments and setters stay explicit and win over the profile -> rows 5-7 (`getMessageDigest`; global `CryptoProviders.getDefault()`) |
| 15 | `core/util/password/BasicPasswordEncryptor.java:67` | Password hash | `MD5` (digester default) | JCA | 1000 it, 8 B salt | **MD5** | `password.basic` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC)` (`core/util/password/BasicPasswordEncryptor.java:84`) -> rows 5-7 (`getMessageDigest`, salt via `random.salt` -> `getSecureRandom`; global `CryptoProviders.getDefault()`); the profile's `legacy` list applies to `checkPassword()` |
| 16 | `core/util/password/StrongPasswordEncryptor.java:69-71` | Password hash | `SHA-256` | JCA | 100000 it, 16 B salt | OK (not a memory-hard KDF) | `password.strong` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG)` (`core/util/password/StrongPasswordEncryptor.java:85`) -> rows 5-7 (global `CryptoProviders.getDefault()`); the profile's `legacy` list applies to `checkPassword()` |
| 17 | `core/util/password/ConfigurablePasswordEncryptor.java:201-205` | Password hash (plain-digest toggle) | user-set, default MD5 | JCA | 1/0 (plain) or 1000/8 | **MD5 default** | `password.configurable` profile via `StandardStringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE)` in the constructor (`core/util/password/ConfigurablePasswordEncryptor.java:103`). `setPlainDigest` (l.247-252) only records the toggle; `applyPlainDigest()` (l.261-269) applies it before first use: `true` explicitly sets 1 iteration and no salt (l.264-265; never overridden by the profile or a `DigesterConfig`), `false` sets nothing, so a `DigesterConfig` or the `password.configurable` profile supplies the iterations and salt size when the digester initializes. `setAlgorithm`/`setProvider*`/`setStringOutputType` and a `DigesterConfig` (`setConfig`, l.115; a `CryptoProviderAwareDigesterConfig` also supplies the crypto provider) win over the profile -> rows 5-7 |
| 18 | `core/util/password/rfc2307/RFC2307MD5PasswordEncryptor.java:63-65`, `RFC2307SMD5PasswordEncryptor.java:66-68`, `RFC2307SHAPasswordEncryptor.java:63-65`, `RFC2307SSHAPasswordEncryptor.java:66-68` (prefixes `{MD5}`/`{SMD5}`/`{SHA}`/`{SSHA}` at l.66/69/66/69) | LDAP password hashes | MD5 / SHA-1 | JCA | 1 it, 0 or 8 B salt | **MD5/SHA-1, single iteration** (format-mandated) | **format-bound** `password.rfc2307.md5` / `.smd5` / `.sha` / `.ssha` profiles via `StandardStringDigester.setProfile(...)` (`RFC2307MD5PasswordEncryptor.java:88`, `RFC2307SMD5PasswordEncryptor.java:92`, `RFC2307SHAPasswordEncryptor.java:88`, `RFC2307SSHAPasswordEncryptor.java:92`; prefixes l.89/93/89/93, salt position flags and lenient salt size check stay explicit setters). A policy override of `algorithm`, `iterations`, `saltSizeBytes` or `outputType` that differs from the built-in value is rejected with `EncryptionInitializationException` when the digester initializes (first `encryptPassword`/`checkPassword`; `CryptoPolicy.checkFormatBound`, `core/crypto/CryptoPolicy.java:1039`, called from l.1145, 1153, 1161, 1194). Only the `CryptoProvider` (global `CryptoProviders.getDefault()`) is swappable; `legacy` is allowed; the programmatic setters are unaffected; see "Format-bound RFC2307 profiles" -> rows 5-7 (`getMessageDigest`, `getSecureRandom` for the SMD5/SSHA salts) |
| 19 | `core/registry/AlgorithmRegistry.java:60-64`, `:80-92` [^19] | Algorithm enumeration (`Security.getAlgorithms("MessageDigest")` l.61, `Security.getAlgorithms("Cipher")` l.81, filtered to `PBE*`) | - | JCA | - | - | `CryptoProviders.getDefault().getAlgorithms("MessageDigest")` (`core/registry/AlgorithmRegistry.java:70`) and `getAlgorithms("Cipher")` (l.90); no policy profile; sorting and `PBE*` filtering unchanged |
| 20 | `jasypt-springsecurity3/src/main/java/org/jasypt/springsecurity3/authentication/rememberme/TokenBasedRememberMeServices.java:148`, `jasypt-springsecurity3/src/main/java/org/jasypt/spring/security3/TokenBasedRememberMeServices.java:151` [^20], `jasypt-springsecurity4/src/main/java/org/jasypt/springsecurity4/authentication/rememberme/TokenBasedRememberMeServices.java:153` | Remember-me token signature (digest of expiry:user:password) | from injected `StringDigester` | core | - | Hash-based, not an HMAC | **No code change (class Javadoc only, l.44-52 / l.44-52 / l.45-53).** The signature is `digester.digest(...)` on the injected `StringDigester` (current l.157 / l.160 / l.162); the class performs no cryptography itself and has no fallback digester (a missing digester throws, l.84,130 / l.87,133 / l.89,135). Routing is that of the injected bean: for a `StandardStringDigester` (or `PooledStringDigester`) without explicit settings, the `digest.default` profile (or the profile given with `setProfile` or the Spring `profile` attribute, row 25) -> `CryptoProvider.getMessageDigest` (row 6), plus the salt from `random.salt` -> `CryptoProvider.getSecureRandom` (rows 5, 8), on the digester's instance provider, its `CryptoProviderAwareDigesterConfig` provider or `CryptoProviders.getDefault()`. A util password encryptor or `Digester` injected instead brings its own profile (rows 14-18) |
| 21 | `PBEPasswordEncoder.java` / `PasswordEncoder.java` fallbacks [^21]: `jasypt-springsecurity2/src/main/java/org/jasypt/springsecurity2/providers/encoding/` `:234` / `:217`; `jasypt-springsecurity2/src/main/java/org/jasypt/spring/security2/` `:236` / `:219`; `jasypt-springsecurity3/src/main/java/org/jasypt/springsecurity3/authentication/encoding/` `:233` / `:216`; `jasypt-springsecurity3/src/main/java/org/jasypt/spring/security3/` `:236` / `:219`; `jasypt-springsecurity4/src/main/java/org/jasypt/springsecurity4/crypto/password/` `:220` / `:203`; `jasypt-acegisecurity/src/main/java/org/jasypt/acegisecurity/` `:235` / `:218`; `jasypt-acegisecurity/src/main/java/org/jasypt/spring/security/` `:237` / `:220` | Default fallbacks `new BasicTextEncryptor()` / `new BasicPasswordEncryptor()` | PBEWithMD5AndDES / MD5 | core | - | **Weak defaults (reversible password storage)** | **No code change (class Javadoc only, `PBEPasswordEncoder` l.56-70, `PasswordEncoder` l.47-61).** `new BasicTextEncryptor()` (current lines, same order as the File:line cell: `:249`, `:251`, `:248`, `:251`, `:235`, `:250`, `:252`) -> `pbe.basic` profile -> rows 1-4 (`getSecretKeyFactory`, `getCipher`, `createPBEParameterSpec`, salt `getSecureRandom`); `new BasicPasswordEncryptor()` (`:232`, `:234`, `:231`, `:234`, `:218`, `:233`, `:235`) -> `password.basic` profile -> rows 5-7 (`getMessageDigest`, salt `getSecureRandom`). Both use the global `CryptoProviders.getDefault()`. The profile is read when the fallback is first used, so `jasypt.crypto.pbe.basic.*` / `jasypt.crypto.password.basic.*` overrides (sysprop, env, file) change the fallback algorithm without code change; proven by `FallbackEncryptorProfileTest` in `jasypt-springsecurity2/src/test/java/org/jasypt/springsecurity2/providers/encoding/`, `jasypt-springsecurity3/src/test/java/org/jasypt/springsecurity3/authentication/encoding/`, `jasypt-springsecurity4/src/test/java/org/jasypt/springsecurity4/crypto/password/` and `jasypt-acegisecurity/src/test/java/org/jasypt/acegisecurity/` (both packages of each module). **Existing behaviour kept:** the fallback `BasicTextEncryptor` is created without a password, so an unconfigured `PBEPasswordEncoder` cannot encode and fails with `EncryptionInitializationException`, exactly as before (`testPbeFallbackWithoutPasswordCannotEncode`). The `PasswordEncoder` fallback needs no password |
| 22 | `Index.java`: `jasypt-spring3-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:108-111,132`, `jasypt-spring31-testapp/src/main/java/org/jasypt/spring3testapp/web/controller/Index.java:107-110,131`, `jasypt-spring4-testapp/src/main/java/org/jasypt/spring4testapp/web/controller/Index.java:107-110,134`; `spring-servlet.xml`: `jasypt-spring{3,31,4}-testapp/src/main/webapp/WEB-INF/spring-servlet.xml:21-41` [^22] | Demo config | PBEWithMD5AndTripleDES (20/30 it), PBEWithMD5AndDES, PBEWithHMACSHA512AndAES_256, SHA-1, MD5 | core | - | **Hard-coded passwords `jasypt`, `something!`, `jasyptIsGreat` (and `leiro`)** | **Demo code, unchanged (lines identical in the current sources); passwords stay flagged here only.** No crypto of their own: `Index.java` uses `StandardPBEStringEncryptor` (explicit `setAlgorithm`/`setKeyObtentionIterations`, so the profile only supplies the salt/IV defaults) -> rows 1-4, and `ConfigurablePasswordEncryptor` (explicit `SHA-1`) -> row 17 / rows 5-7; `spring-servlet.xml` uses the Spring `encryption` namespace (`encryptor-config`, `byte-`/`string-`/`big-decimal-`/`big-integer-encryptor` -> rows 1-4; `basic-text-encryptor` -> row 11; `strong-text-encryptor` -> row 12; `string-`/`byte-digester` -> rows 5-7; `configurable-password-encryptor` -> row 17), all with explicit `algorithm` attributes, which win over profiles. **Caveat:** the demo POMs still depend on the released artifacts (`jasypt`/`jasypt-spring3` and `jasypt-spring31` `1.9.3`, `jasypt`/`jasypt-spring4` `1.9.3-SNAPSHOT`; for example `jasypt-spring3-testapp/pom.xml:146-153`, `jasypt-spring4-testapp/pom.xml:154-161`), not the in-repo core, and they are not part of the aggregator or the forbiddenapis guard (optional targets, MILESTONE work item 1). The routing above applies once they are built against the in-repo `1.9.4-SNAPSHOT` core |
| 23 | `jasypt/src/main/java/org/jasypt/web/pbeconfig/WebPBEInitializer.java:44` (javadoc, `PBEWithMD5AndDES`; validation word `jasypt` at l.47) and test classes under `*/src/test` | Examples and test passwords | various | - | - | Hard-coded passwords in tests and docs (acceptable) | **Documentation and test code, no production call site.** `WebPBEInitializer.java:44,47` (unchanged) is a Javadoc usage example; the `StandardPBEStringEncryptor` it shows routes through rows 1-4 like any other. Test classes deliberately use fixed passwords, fixed salts/IVs (golden vectors, row 10 generators) and direct JCA calls (see "Absence statements"); forbiddenapis checks main classes only (goal `check`, not `testCheck`), so tests may compare SPI results with plain JCA. Test-scope providers (`RecordingCryptoProvider`, `FailingCryptoProvider`, `BouncyCastleCryptoProvider` and the forked-IT providers) live in `org.jasypt.crypto` under `jasypt/src/test` |
| 24 | XSD `profile` attribute on `byte-encryptor`, `string-encryptor`, `big-decimal-encryptor`, `big-integer-encryptor` (`xml3/31/4` `jasypt-spring{3,31,4}-encryption-1.xsd:129,195,262,328`); parser `EncryptorBeanDefinitionParser.java:47,80` (`processStringAttribute` -> property `profile`); factory bean `EncryptorFactoryBean.java:219` (`setProfile`), applied at l.296-304 (spring31: l.218, l.295-303) | Spring XML: PBE profile selection (new, optional, default null) | the selected `pbe.*` profile | core | from the profile | - (inherits the flags of the selected profile, rows 1, 11-13) | `CryptoPolicyProfiles.validatePBEProfile` (`CryptoPolicyProfiles.java:49`): name must exist (`CryptoPolicy.getProfileNames()`, l.67), must start with `pbe.` (l.72), and is resolved once with `CryptoPolicy.get(profile)` (l.79) so that an unknown name, a wrong-kind profile or an invalid configured value fails the context startup. Then `java.beans.Statement` `setProfile(profile)` on the created `StandardPBE*Encryptor`/`PooledPBE*Encryptor` -> that profile -> rows 1-4. **Precedence (Design Decision 3, approach 1):** the profile only supplies defaults; explicit attributes (`algorithm`, `key-obtention-iterations`, `salt-generator-bean`, `iv-generator-bean`, `provider-*`, `string-output-type`) and the `config-bean` always win, and the profile's own values stay overridable by sysprop > env > `jasypt-crypto.properties`. Without the attribute the encryptor uses `pbe.default` exactly as before |
| 25 | XSD `profile` attribute on `byte-digester`, `string-digester` (`jasypt-spring{3,31,4}-encryption-1.xsd:546,615`); parser `DigesterBeanDefinitionParser.java:48,88`; factory bean `DigesterFactoryBean.java:259` (`setProfile`), applied at l.329-337 (same lines in all three modules) | Spring XML: digest profile selection (new, optional, default null) | the selected `digest.*`/`password.*` profile | core | from the profile | - (inherits the flags of the selected profile, rows 5, 14-18) | `CryptoPolicyProfiles.validateDigesterProfile` (`CryptoPolicyProfiles.java:54`): accepts only existing `digest.*`/`password.*` names and resolves them with `CryptoPolicy.get` (l.79; a `password.rfc2307.*` profile keeps its format-bound validation, but the element sets no `{...}` prefix). Then `setProfile(profile)` on the created `StandardByteDigester`/`StandardStringDigester`/Pooled digester -> that profile -> rows 5-7 (`getMessageDigest`, salt `getSecureRandom`; the String digester also takes `outputType` from it). Same precedence as row 24: explicit attributes (`algorithm`, `iterations`, `salt-size-bytes`, `string-output-type`, ...) and the `config-bean` win; without the attribute `digest.default` is used as before |
| 26 | XSD `crypto-provider` attribute (bean reference) on the four encryptor elements (`jasypt-spring{3,31,4}-encryption-1.xsd:144,210,277,343`) and the two digester elements (l.561,630); parsers `EncryptorBeanDefinitionParser.java:48,81` and `DigesterBeanDefinitionParser.java:49,89` (`processBeanAttribute` -> property `cryptoProvider`); factory beans `EncryptorFactoryBean.java:231` / `DigesterFactoryBean.java:271` (`setCryptoProvider`), applied at `EncryptorFactoryBean.java:305-312` (spring31: l.230, l.304-311) and `DigesterFactoryBean.java:338-345` | Spring XML: per-instance `CryptoProvider` (new, optional, default null) | any (`CryptoProvider` bean) | `CryptoProvider` bean | - | depends on the provider | `Statement` `setCryptoProvider(bean)` on the created encryptor/digester -> per-instance provider, highest provider precedence: `setCryptoProvider` > `CryptoProviderAware*Config` (row 27) > `CryptoProviders.getDefault()` (`SPBE:913-924`, `SBD:1157-1168`). That provider serves `getSecretKeyFactory`, `getCipher`, `createPBEParameterSpec` (rows 2-4) or `getMessageDigest` (row 6), and `getSecureRandom` for the default salt/IV generators the object creates itself (rows 1, 5); pool members and legacy encryptors/digesters get the same provider. Without the attribute the global default is used as before |
| 27 | XSD `crypto-provider` attribute on `encryptor-config` (`jasypt-spring{3,31,4}-encryption-1.xsd:66`) and `digester-config` (l.466); parsers `EncryptorConfigBeanDefinitionParser.java:59,74,165` and `DigesterConfigBeanDefinitionParser.java:60,76,193` (accepted in the simple-config attribute set, `processBeanAttribute` -> property `cryptoProvider`); target classes `core/encryption/pbe/config/SimplePBEConfig.java:502` and `core/digest/config/SimpleDigesterConfig.java:542` (`setCryptoProvider`, inherited by the `SimpleString*`/`Environment*` config classes the parsers choose) | Spring XML: `CryptoProvider` on a config bean (new, optional, default null) | any (`CryptoProvider` bean) | `CryptoProvider` bean | - | depends on the provider | `CryptoProviderAwarePBEConfig.getCryptoProvider()` (`SPBE:916-918`) / `CryptoProviderAwareDigesterConfig.getCryptoProvider()` (`SBD:1160-1162`), read in `initialize()` of every encryptor/digester that uses the config bean (`config-bean` attribute or `setConfig`) -> same methods as row 26. Lower precedence than an element-level `crypto-provider` (row 26), higher than `CryptoProviders.getDefault()` |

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
  which have the same fallbacks. All lines verified, in the baseline and in the
  current sources (the Milestone 4 class Javadoc moved them by 15 lines).
[^22]: Spec gave `spring-servlet.xml:21-31` for spring4 only. The hard-coded demo
  passwords in all three apps are on l.21-33, and the demo algorithm settings extend
  to l.41 (`configurable-password-encryptor algorithm="SHA-1"`). The spec did not
  list the fourth demo password, `leiro` (l.33, `strong-text-encryptor`).

### Demo-app hard-coded passwords (spec +++9+++)

These are demo values for the sample web apps, not secrets. They are flagged here
only, and the code is not changed. The lines are the same in the baseline and the
current sources.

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
`*.xml`/`*.properties` where relevant. They were run on the baseline and repeated
on the current sources:

- **No call site bypasses the SPI (verified by the build-time guard).** With the
  forbiddenapis guard bound to `verify` (see "Build-time guard"), the full
  aggregator build reports `0 error(s)` in all 14 modules: `jasypt` (115 main
  classes scanned), `jasypt-spring2` (8), `jasypt-spring3` (24), `jasypt-spring31`
  (22), `jasypt-spring4` (21), `jasypt-hibernate3` (50), `jasypt-hibernate4` (25),
  `jasypt-hibernate5` (25), `jasypt-springsecurity2` (4), `jasypt-springsecurity3`
  (6), `jasypt-springsecurity4` (3), `jasypt-acegisecurity` (4), `jasypt-wicket13`
  (4) and `jasypt-wicket15` (2). The guard therefore found **no new call site**:
  no JCA lookup outside `org.jasypt.crypto`, in particular none in the
  `intf/service`, `intf/cli` or `properties` packages that the milestone listed
  as a risk. A source search for `(Cipher|SecretKeyFactory|MessageDigest|SecureRandom|Mac|KeyGenerator|KeyPairGenerator).getInstance`,
  `Security.getAlgorithms` and `new PBEParameterSpec` in `src/main` of every
  module also finds matches only in `jasypt/src/main/java/org/jasypt/crypto/`.
  `org.jasypt.intf.service.JasyptStatelessService` (CLI) only builds Standard
  encryptors/digesters (rows 1-7) and is covered by `CryptoProviderSweepTest`.
- `grep -rnE "javax\.crypto\.Mac|Mac\.getInstance|Hmac"`: no matches. There is
  **no `javax.crypto.Mac`** usage. The only HMAC is inside the JCA PBE algorithm name
  `PBEWithHMACSHA512AndAES_256`.
- `grep -rnE "KeyPairGenerator|java\.security\.Signature|Signature\.getInstance|KeyAgreement|[^t]KeyFactory|\"RSA|\"EC\"|ECDSA|\"DSA"`:
  no matches. There is **no asymmetric cryptography** (RSA/EC/DSA, `KeyPairGenerator`,
  `Signature`, `KeyFactory`, `KeyAgreement`). A looser pattern (`\bRSA`, `KeyFactory\b`)
  also matches `SecretKeyFactory` and random characters in test vectors, which are
  not asymmetric usage.
- `grep -rn "KeyGenerator"`: no matches in code (only the defense-in-depth entry of
  `jasypt/src/build/crypto-signatures.txt`). There is **no `KeyGenerator`** usage.
- `grep -rnE "java\.util\.Random|new Random\(|Math\.random|ThreadLocalRandom"` has
  **three matches, none in a cryptographic role**:
  - `jasypt/src/main/java/org/jasypt/commons/CommonUtils.java:274`:
    `nextRandomInt()` returns `(int)(Math.random() * Integer.MAX_VALUE)`, which is
    backed by `java.util.Random`. Its only caller is
    `jasypt/src/main/java/org/jasypt/properties/EncryptableProperties.java:79`,
    which uses it as an identity key to register the instance in
    `EncryptablePropertiesEncryptorRegistry`. This is not used for salts, IVs or keys.
  - `jasypt-hibernate5/src/test/java/org/jasypt/hibernate5/test/TestHibernateTypes.java:29,178`
    (test only): `import java.util.Random` and `new BigInteger(256, new Random())`
    generate test data.

  The spec's sentence "no `java.util.Random` usage anywhere" is therefore not literally
  true. It holds for every cryptographic path: all salt and IV randomness comes from
  `SecureRandom` obtained through `CryptoProvider.getSecureRandom` (rows 8, 9).
- **The Wicket (`jasypt-wicket13/15`), Hibernate (`jasypt-hibernate3/4/5`) and Spring
  (`jasypt-spring2/3/31/4`) modules make no direct JCA calls** and route all their
  crypto through core. Their only `java.security` reference is the
  `java.security.Provider` type, used for the `setProvider(...)` pass-through (for
  example `jasypt-hibernate5/src/main/java/org/jasypt/hibernate5/encryptor/HibernatePBEStringEncryptor.java:321-329`
  and the Spring XML `EncryptorFactoryBean`/`DigesterFactoryBean`), which reaches the
  SPI as a `ProviderRef` (row 2).
  - **Wicket, unchanged** (`src/main` identical to the baseline; only the POMs gained
    the guard): `jasypt-wicket13/src/main/java/org/jasypt/wicket13/JasyptCrypt.java:61,81,101`,
    its legacy-package copy `jasypt-wicket13/src/main/java/org/jasypt/wicket/JasyptCrypt.java:61,81,101`
    and `jasypt-wicket15/src/main/java/org/jasypt/wicket15/JasyptCrypt.java:59,79,99`
    take an injected `PBEByteEncryptor` (constructor) and only call its
    `decrypt()`/`encrypt()`; `JasyptCryptFactory` (`jasypt-wicket13/.../wicket13/JasyptCryptFactory.java:69`,
    `.../wicket/JasyptCryptFactory.java:72`, `jasypt-wicket15/.../wicket15/JasyptCryptFactory.java:69`)
    passes the encryptor through. Routing is that of the injected encryptor (rows 1-4,
    or rows 11-13 for a util encryptor).
  - **Hibernate, unchanged** (`src/main` identical to the baseline): the registries
    `jasypt-hibernate3/src/main/java/org/jasypt/hibernate3/encryptor/HibernatePBEEncryptorRegistry.java:95-98`
    (legacy package `.../hibernate/encryptor/HibernatePBEEncryptorRegistry.java:98-101`),
    `jasypt-hibernate4/src/main/java/org/jasypt/hibernate4/encryptor/HibernatePBEEncryptorRegistry.java:94-97`
    and `jasypt-hibernate5/src/main/java/org/jasypt/hibernate5/encryptor/HibernatePBEEncryptorRegistry.java:94-97`
    only store registered encryptors in `HashMap`s (`register*`/`get*` methods, for
    example hibernate5 l.122-330). The `Hibernate*Encryptor` wrappers create a core
    `StandardPBE*Encryptor` (for example `jasypt-hibernate5/src/main/java/org/jasypt/hibernate5/encryptor/HibernatePBEStringEncryptor.java:139`),
    and the encrypted types create one when configured by parameters (for example
    `jasypt-hibernate5/src/main/java/org/jasypt/hibernate5/type/AbstractEncryptedAsStringType.java:260`):
    `pbe.default` -> rows 1-4.
  - The Spring Security and Acegi modules likewise delegate to core (rows 20, 21),
    and the Spring XML namespaces only configure core objects (rows 24-27).
- Direct JCA calls in `src/test` are test-only and outside the guard (goal `check`
  covers main classes): `MessageDigest.getInstance` in
  `jasypt/src/test/java/org/jasypt/util/digest/MessageDigesterTest.java:41,56,67`, and
  `Security.addProvider(new BouncyCastleProvider())` in the BouncyCastle*Test,
  StandardStringDigesterTest, StandardHexadecimalStringDigesterTest and
  ConfigurablePasswordEncryptorTest classes.
- All production JCA calls are in package `org.jasypt.crypto`
  (`JcaCryptoProvider`, used through `CryptoProviders`). The five baseline call-site
  classes `StandardPBEByteEncryptor`, `StandardByteDigester`, `RandomSaltGenerator`,
  `RandomIvGenerator` and `AlgorithmRegistry` (rows 2-4, 6-9, 19) now go through the
  SPI.

## Configuration

### Profiles and key vocabulary

Every default comes from a named `CryptoPolicy` profile
(`core/crypto/CryptoPolicy.java:200-228` defines the names). Each profile is described
by a fixed set of camelCase keys. Users depend on these names, so they must not
change:

| Key | Meaning | Values |
|---|---|---|
| `algorithm` | JCA PBE / digest algorithm name | any JCA name |
| `iterations` | Key-obtention iterations (PBE) or hash iterations (digest) | int > 0 |
| `saltSizeBytes` | Salt size in bytes | int >= 0 |
| `ivGenerator` | IV generator type | `none` or `random`. Fixed IV generators can only be set programmatically. |
| `ivSizeBytes` | IV size in bytes | int >= 0 |
| `secureRandomAlgorithm` | `SecureRandom` algorithm for salts and IVs | JCA name. Read from `random.salt` / `random.iv`; on `digest.*`/`password.*` profiles it is accepted but unused and logs a warning (see below). |
| `legacy` | Fallback algorithms tried only by `decrypt()`/`matches()` after the primary attempt fails | comma-separated `algorithm[:iterations[:ivGenerator]]` entries, empty by default. `iterations` is an int > 0; absent, the primary's count applies. `ivGenerator` (`pbe.*` profiles only) is `none` or `random`, as for the `ivGenerator` key; absent, the entry uses the primary's IV generator. An empty `iterations` is allowed only before an `ivGenerator` (`PBEWithMD5AndDES::none`). `digest.*`/`password.*` profiles reject the `ivGenerator` component. Examples: `PBEWithMD5AndDES:1000,PBEWithMD5AndTripleDES`; `PBEWithMD5AndDES::none` after a rotation to `ivGenerator=random` |
| `outputType` | String encoding of the output | `base64` or `hexadecimal` |

Each profile reads only the keys that apply to it: digest profiles ignore the IV
keys, and the `random.*` profiles read only `secureRandomAlgorithm`. An unknown
profile name throws `IllegalArgumentException`; a malformed value throws
`EncryptionInitializationException` naming the key and its source.

### Precedence (highest first)

1. **Explicit setter or config object** on the encryptor or digester: `setAlgorithm`,
   `setKeyObtentionIterations`/`setIterations`, `setSaltSizeBytes`,
   `setSaltGenerator`, `setIvGenerator`, `setStringOutputType`, ..., or a
   `PBEConfig`/`DigesterConfig` value. In Spring XML these are the explicit element
   attributes and the `config-bean` (rows 24-25). The consumer classes enforce this
   rule: they consult the policy only for values that were not set, so code that
   sets algorithms explicitly behaves exactly as before.
2. **System property** `jasypt.crypto.<profile>.<key>`, for example
   `-Djasypt.crypto.pbe.default.saltSizeBytes=16`.
3. **Environment variable** `JASYPT_CRYPTO_<PROFILE>_<KEY>` (mapping below).
4. **`jasypt-crypto.properties`**: by default the classpath resource
   `jasypt-crypto.properties` at the classpath root (looked up through the thread
   context class loader, then jasypt's own class loader, then the system class
   loader), or, if `-Djasypt.crypto.config=<path>` is set, that file instead. A set
   but unreadable `jasypt.crypto.config` path fails with
   `EncryptionInitializationException`. The file uses the same keys as the system
   properties, for example `jasypt.crypto.pbe.default.iterations=1000`
   (`CryptoPolicy.SYSTEM_PROPERTY_CONFIG` / `CONFIG_RESOURCE_NAME`,
   `core/crypto/CryptoPolicy.java:190-192`, lookup l.399-437).
5. **Built-in default** (tables below), equal to the legacy constants and literals.

Which profile is consulted is chosen by the consumer: `pbe.default` /
`digest.default` unless `setProfile(...)` names another one. The util classes
(rows 11-18) and the Spring Security/Acegi fallbacks (row 21) select their profile
this way, and the Spring XML `profile` attribute (rows 24-25) does the same. The
selected profile only supplies defaults (level 5, overridable by levels 2-4); it
never outranks level 1 (Design Decision 3).

Sources are consulted on every `CryptoPolicy.get(...)`. Consumers call it once, at
the start of `initialize()` (or at construction for the random generators and the
util classes that initialize in their constructor, such as
`BasicPasswordEncryptor`), so overrides must be in place before first use. The
properties file is loaded lazily and cached; `CryptoPolicy.reset()` clears the
cache (tests). Reading ambient configuration under a `SecurityManager` treats a
`SecurityException` as "source absent" and falls through to the next level.

### Environment variable name mapping

- Profile: upper-case, with `.` and `-` replaced by `_`.
- Key: camelCase split into `UPPER_SNAKE`.
- Prefix: `JASYPT_CRYPTO_` (`core/crypto/CryptoPolicy.java:188`).

| Profile / key | System property | Environment variable |
|---|---|---|
| `pbe.default` / `saltSizeBytes` | `jasypt.crypto.pbe.default.saltSizeBytes` | `JASYPT_CRYPTO_PBE_DEFAULT_SALT_SIZE_BYTES` |
| `pbe.basic` / `algorithm` | `jasypt.crypto.pbe.basic.algorithm` | `JASYPT_CRYPTO_PBE_BASIC_ALGORITHM` |
| `password.rfc2307.ssha` / `algorithm` | `jasypt.crypto.password.rfc2307.ssha.algorithm` | `JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_ALGORITHM` |
| `random.salt` / `secureRandomAlgorithm` | `jasypt.crypto.random.salt.secureRandomAlgorithm` | `JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM` |
| `pbe.aes256` / `ivGenerator` | `jasypt.crypto.pbe.aes256.ivGenerator` | `JASYPT_CRYPTO_PBE_AES256_IV_GENERATOR` |

### Built-in profiles

These values are copied from the legacy constants and literals and are **not
changed**. `-` means the key does not apply to the profile. `SHA1PRNG` for PBE and
digest profiles is the algorithm of the default `RandomSaltGenerator`/`RandomIvGenerator`
that the Standard classes create. `legacy` is empty for every built-in profile.

PBE profiles (`StandardPBEStringEncryptor.DEFAULT_STRING_OUTPUT_TYPE` = `base64`):

| Profile | algorithm | iterations | saltSizeBytes | ivGenerator | ivSizeBytes | secureRandomAlgorithm | outputType | Source rows / constants |
|---|---|---|---|---|---|---|---|---|
| `pbe.default` | `PBEWithMD5AndDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 1: `StandardPBEByteEncryptor.DEFAULT_ALGORITHM`, `DEFAULT_KEY_OBTENTION_ITERATIONS`, `DEFAULT_SALT_SIZE_BYTES`, `DEFAULT_IV_SIZE_BYTES`, `NoIvGenerator` (baseline l.706) |
| `pbe.basic` | `PBEWithMD5AndDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 11: Basic{Text,Binary,IntegerNumber,DecimalNumber}Encryptor; row 21 fallbacks |
| `pbe.strong` | `PBEWithMD5AndTripleDES` | 1000 | 8 | `none` | 16 | `SHA1PRNG` | `base64` | Row 12: Strong{Text,Binary,IntegerNumber,DecimalNumber}Encryptor |
| `pbe.aes256` | `PBEWithHMACSHA512AndAES_256` | 1000 | 8 | `random` | 16 | `SHA1PRNG` | `base64` | Row 13: AES256{Text,Binary,IntegerNumber,DecimalNumber}Encryptor |

Digest and password profiles (`StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE` = `base64`; IV keys do not apply):

| Profile | algorithm | iterations | saltSizeBytes | secureRandomAlgorithm | outputType | Source rows / constants |
|---|---|---|---|---|---|---|
| `digest.default` | `MD5` | 1000 | 8 | `SHA1PRNG` | `base64` | Rows 5-7: `StandardByteDigester.DEFAULT_ALGORITHM`, `DEFAULT_ITERATIONS`, `DEFAULT_SALT_SIZE_BYTES` |
| `digest.plain` | `MD5` | 1 | 0 | - | - (byte output) | Row 14: `Digester.DEFAULT_ALGORITHM`, `ITERATIONS`, `SALT_SIZE_BYTES` |
| `password.basic` | `MD5` | 1000 | 8 | `SHA1PRNG` | `base64` | Row 15: `BasicPasswordEncryptor` (digester defaults); row 21 fallbacks |
| `password.strong` | `SHA-256` | 100000 | 16 | `SHA1PRNG` | `base64` | Row 16: `StrongPasswordEncryptor` (baseline l.69-71) |
| `password.configurable` | `MD5` | 1000 (1 with `plainDigest`) | 8 (0 with `plainDigest`) | `SHA1PRNG` | `base64` | Row 17: `ConfigurablePasswordEncryptor` (baseline l.201-205) |
| `password.rfc2307.md5` | `MD5` | 1 | 0 | - | `base64` | Row 18: `RFC2307MD5PasswordEncryptor`, prefix `{MD5}` |
| `password.rfc2307.smd5` | `MD5` | 1 | 8 | `SHA1PRNG` | `base64` | Row 18: `RFC2307SMD5PasswordEncryptor`, prefix `{SMD5}`, inverted salt positions, lenient salt size check |
| `password.rfc2307.sha` | `SHA-1` | 1 | 0 | - | `base64` | Row 18: `RFC2307SHAPasswordEncryptor`, prefix `{SHA}` |
| `password.rfc2307.ssha` | `SHA-1` | 1 | 8 | `SHA1PRNG` | `base64` | Row 18: `RFC2307SSHAPasswordEncryptor`, prefix `{SSHA}`, inverted salt positions, lenient salt size check |

The `password.rfc2307.*` profiles are **format-bound** (see "Format-bound RFC2307
profiles").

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
salts: the Standard classes create their default generators from `random.salt` /
`random.iv`. When the key is configured on a `digest.*` or `password.*` profile,
`CryptoPolicy` logs a `java.util.logging` WARNING (logger
`org.jasypt.crypto.CryptoPolicy`, once per policy instance, profile, source and
value) pointing to `jasypt.crypto.random.salt.secureRandomAlgorithm` instead.
Outputs do not change. The public `DEFAULT_*` constants stay for binary
compatibility and are documented as "built-in default of profile X".

### Provider resolution

`CryptoProviders.getDefault()` (`core/crypto/CryptoProviders.java:105`) resolves
the global `CryptoProvider` once (lazy, thread-safe double-checked init on a
volatile field), in this order:

1. `CryptoProviders.setDefault(...)` (programmatic, l.133; `setDefault(null)` and
   `reset()` clear it and the next call resolves again)
2. `-Djasypt.crypto.provider=<FQCN>` (`SYSTEM_PROPERTY_PROVIDER`, l.86)
3. `ServiceLoader`: a `META-INF/services/org.jasypt.crypto.CryptoProvider` entry on
   the classpath (l.232)
4. `JcaCryptoProvider` (l.200), the built-in provider. It reproduces the legacy JCA
   logic exactly.

Classes load through the thread context class loader first, then through jasypt's
own loader. A misconfigured provider (unknown class, not a `CryptoProvider`,
abstract, no public no-arg constructor, broken services entry) fails with
`EncryptionInitializationException` and never silently falls back.

Per-instance overrides, highest first, for an encryptor or digester:

1. `setCryptoProvider(CryptoProvider)` on the Standard or Pooled encryptor/digester
   (Spring: element attribute `crypto-provider`, row 26). `null` reverts to the next
   level.
2. A config object implementing `CryptoProviderAwarePBEConfig` /
   `CryptoProviderAwareDigesterConfig` with a non-null `getCryptoProvider()`.
   `SimplePBEConfig` and `SimpleDigesterConfig` (and their subclasses) implement
   them with a null default (Spring: `crypto-provider` on `encryptor-config` /
   `digester-config`, row 27). Existing `PBEConfig`/`DigesterConfig` implementers
   compile unchanged.
3. `CryptoProviders.getDefault()`.

The resolved provider also serves the default salt/IV generators the object creates
itself, its pool members and its legacy encryptors/digesters. `RandomSaltGenerator`
and `RandomIvGenerator` have their own `setCryptoProvider` (re-obtains the
`SecureRandom`; `null` reverts to the default) and `(algorithm, CryptoProvider)`
constructors. The util classes (rows 11-18) have no `setCryptoProvider`; they use
the global default. The existing `setProvider(java.security.Provider)` /
`setProviderName(String)` options are passed to the SPI unchanged as a
`ProviderRef` (`Provider` object > provider name > default, as before).

## Spring XML attributes (`jasypt-spring3`, `jasypt-spring31`, `jasypt-spring4`)

The `encryption` namespace (same namespace URI, same schema location, unchanged
`spring.schemas`) has additive, optional, default-null attributes since 1.9.4
(rows 24-27):

| Element | Attribute | Effect |
|---|---|---|
| `byte-encryptor`, `string-encryptor`, `big-decimal-encryptor`, `big-integer-encryptor` | `profile` | `pbe.*` profile that supplies the defaults (`setProfile`) |
| same | `crypto-provider` | bean name of a `CryptoProvider`, per-instance provider (`setCryptoProvider`) |
| `byte-digester`, `string-digester` | `profile` | `digest.*` or `password.*` profile that supplies the defaults |
| same | `crypto-provider` | per-instance provider |
| `encryptor-config`, `digester-config` | `crypto-provider` | provider of every encryptor/digester using this config bean (`CryptoProviderAware*Config` route) |

The fixed-purpose elements (`basic-text-encryptor`, `strong-text-encryptor`,
`basic-password-encryptor`, `strong-password-encryptor`,
`configurable-password-encryptor`) have no new attributes; they follow their util
class profiles (rows 11, 12, 15-17).

Rules:

- **Precedence** (Design Decision 3, approach 1): the `profile` only supplies
  defaults. Explicit attributes of the element and the `config-bean` always win; the
  profile's own values can still be overridden by system properties, environment
  variables and `jasypt-crypto.properties`. For the provider: element
  `crypto-provider` > config-bean `crypto-provider` > global default.
- **Validation:** an unknown profile name, a profile of the wrong kind (`pbe.*` on a
  digester, `digest.*`/`password.*` on an encryptor) or an invalid externally
  configured value of the profile fails the bean creation and therefore the context
  startup (`IllegalArgumentException`, or `EncryptionInitializationException` for
  invalid configured values; `CryptoPolicyProfiles`).
- Without the new attributes every element behaves exactly as before.

Example:

```xml
<beans xmlns="http://www.springframework.org/schema/beans"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:encryption="http://www.jasypt.org/schema/encryption"
    xsi:schemaLocation="http://www.springframework.org/schema/beans
        http://www.springframework.org/schema/beans/spring-beans-4.0.xsd
        http://www.jasypt.org/schema/encryption
        http://www.jasypt.org/schema/encryption/jasypt-spring4-encryption-1.xsd">

  <!-- Any org.jasypt.crypto.CryptoProvider implementation -->
  <bean id="bcProvider" class="com.example.crypto.BouncyCastleCryptoProvider"/>

  <!-- Defaults from pbe.aes256 (AES-256, random IV), primitives from bcProvider -->
  <encryption:string-encryptor id="aesEncryptor" password="${app.password}"
      profile="pbe.aes256" crypto-provider="bcProvider"/>

  <!-- Explicit algorithm wins over the profile's algorithm; the profile still
       supplies the remaining defaults -->
  <encryption:string-encryptor id="desEncryptor" password="${app.password}"
      profile="pbe.strong" algorithm="PBEWithMD5AndDES"/>

  <!-- password.strong settings (SHA-256, 100000 iterations, 16-byte salt) -->
  <encryption:string-digester id="passwordDigester" profile="password.strong"/>

  <!-- Every encryptor using this config gets bcProvider, unless the element
       sets its own crypto-provider -->
  <encryption:encryptor-config id="cfg" password="${app.password}"
      crypto-provider="bcProvider"/>
  <encryption:byte-encryptor id="byteEncryptor" config-bean="cfg"/>
</beans>
```

## Legacy decryption fallback (PBE)

The `legacy` key of a `pbe.*` profile lets an algorithm be rotated without
orphaning existing ciphertexts.

- The list is empty by default. In that case `decrypt()` behaves as before and
  raises the same opaque `EncryptionOperationNotPossibleException`.
- `encrypt()` always uses the primary configuration.
- `decrypt()` tries the primary configuration first. Only if it throws
  `EncryptionOperationNotPossibleException` are the legacy entries tried, in
  order. Each entry is a lazily initialized internal `StandardPBEByteEncryptor`
  that shares the password, salt generator, **IV generator**, provider settings and
  `CryptoProvider` of the primary (`SPBE:1095-1163`). An entry without
  `:iterations` (or with an empty one) uses the primary's iteration count.
- **Entry syntax:** `algorithm[:iterations[:ivGenerator]]`. The optional
  `ivGenerator` component (`none` or `random`, case-insensitive) replaces the
  primary's IV generator for that entry only: `none` -> `NoIvGenerator`,
  `random` -> a `RandomIvGenerator` driven by the `random.iv` profile on the
  same `CryptoProvider` as the primary's default generators (`SPBE:1120-1123`,
  through the same `createDefaultIvGenerator` factory as the primary, l.1070-1078).
  Without the component the entry inherits the primary's IV generator, exactly as
  before. Examples: `PBEWithMD5AndDES::none`, `PBEWithMD5AndDES:1000:none`,
  `PBEWithHMACSHA512AndAES_256:1000:random`. Malformed entries (an IV value other
  than `none`/`random`, more than three components, an empty `iterations` without
  an IV component) fail with `EncryptionInitializationException` naming the key and
  its source. The `SecureRandom` of a `random` entry is obtained when the primary
  initializes, so an unavailable `random.iv` algorithm fails initialization, as for
  a primary `ivGenerator=random`.
- If every entry fails, the primary's original exception is re-thrown.
- Pooled encryptors fall back too, because every pool member is a
  `StandardPBEByteEncryptor` that receives the resolved legacy list, including
  the entries' `ivGenerator` components.
- **Limitation (no integrity check):** the fallback triggers only on a decryption
  failure. PBE ciphertexts carry no integrity check, so a legacy ciphertext that
  happens to pass the primary cipher's padding check (about 1 in 256 for 8-byte
  block ciphers such as DES/3DES) is returned as garbage without trying the legacy
  entries. Re-encrypt data under the new algorithm as soon as practical.
- **Rotations that change the IV layout need the `ivGenerator` component.** An
  entry without it uses the primary's IV generator. After a rotation from an
  IV-less configuration (`ivGenerator=none`, for example the built-in
  `pbe.default`/`pbe.basic`/`pbe.strong`) to `ivGenerator=random`, the entry
  `PBEWithMD5AndDES` would read the first ciphertext block of an old ciphertext as
  an IV. Old ciphertexts of one block then fail, and longer ones can decrypt
  **silently to corrupted data** (PBES1 ignores that IV, CBC decrypts the remaining
  blocks and the padding check passes). Use `PBEWithMD5AndDES::none` instead (see
  "How to rotate to stronger algorithms"). In the other direction (an IV-less
  primary, old data with a random IV), use for example
  `PBEWithHMACSHA512AndAES_256::random`. Rotations that keep the IV layout (for
  example DES -> 3DES, or more iterations of the same algorithm) need no
  component.
- Password retention: with a non-empty list, each legacy encryptor keeps its own
  `char[]` password copy until its first use (documented in the
  `StandardPBEByteEncryptor` class Javadoc).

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
- Entries are `algorithm[:iterations]`. Digesters have no IV, so the
  `:ivGenerator` component of the PBE entry syntax is rejected with
  `EncryptionInitializationException`, both by the policy (`digest.*`/`password.*`
  profiles, naming the key and its source) and by the digester itself
  (`SBD:799-810`), never silently ignored.
- Because the legacy entries share the primary's salt size, a rotation that also
  changes `saltSizeBytes` cannot verify the old hashes through `legacy`; rotate the
  algorithm and/or iterations only.

## Format-bound RFC2307 profiles

The `password.rfc2307.md5`, `password.rfc2307.smd5`, `password.rfc2307.sha` and
`password.rfc2307.ssha` profiles (row 18) are **format-bound**. The LDAP
`{MD5}`, `{SMD5}`, `{SHA}` and `{SSHA}` prefixes fix the digest algorithm, a
single iteration, the salt size (none, or 8 bytes) and Base64 output.

- A policy override (system property, environment variable or
  `jasypt-crypto.properties`) of `algorithm`, `iterations`, `saltSizeBytes` or
  `outputType` whose value differs from the built-in one is rejected:
  `CryptoPolicy.get()` throws `EncryptionInitializationException`, naming the
  key and its source (`CryptoPolicy.checkFormatBound`,
  `core/crypto/CryptoPolicy.java:1039`). The RFC2307 encryptors resolve their
  profile when their digester initializes, so the first
  `encryptPassword()`/`checkPassword()` fails. Overrides are never silently
  ignored and never produce non-standard output. An override equal to the
  built-in value is accepted.
- Only the `CryptoProvider` is swappable, through the global default
  `CryptoProviders.getDefault()` (the RFC2307 encryptors have no
  `setCryptoProvider`). The output is unchanged.
- The `legacy` list is allowed. It only affects `checkPassword()`, never the
  output.
- The programmatic setters (`setSaltSizeBytes` on the SMD5/SSHA encryptors and
  `setStringOutputType` on all four) are explicit caller choices and keep
  working as before. Values other than the defaults produce output that does
  not follow RFC2307, at the caller's own risk.
- Selecting a `password.rfc2307.*` profile on a Spring `string-digester` (row 25)
  supplies the values only (no `{...}` prefix) and is subject to the same
  validation.

## How to rotate to stronger algorithms

Rotation is a configuration change: set the profile keys as system properties,
environment variables or entries of `jasypt-crypto.properties` (all equivalent,
see "Precedence"), before the affected objects are first used. Only objects that
take the value from the profile are affected; objects with an explicit setter or
config value (including explicit Spring XML attributes) keep their explicit value
and must be changed in code or XML.

General procedure:

1. Pick the profile the data was produced with (row's "Routes through" column):
   `pbe.default` for plain `StandardPBE*Encryptor`s, `pbe.basic` for
   `Basic*Encryptor` and the Spring Security `PBEPasswordEncoder` fallback,
   `password.basic` for `BasicPasswordEncryptor` and the `PasswordEncoder`
   fallback, and so on.
2. Set the new primary values and list the previous configuration in `legacy`, so
   existing ciphertexts and hashes keep decrypting/matching.
3. Re-encrypt data and re-hash passwords (after a successful check) under the new
   primary configuration, then remove the `legacy` entries.

Examples (all checked against the current build):

- **PBE, keep the IV layout (works with `legacy`):** DES -> 3DES for
  `pbe.default`. Old ciphertexts decrypt through the fallback.

  ```properties
  jasypt.crypto.pbe.default.algorithm=PBEWithMD5AndTripleDES
  jasypt.crypto.pbe.default.legacy=PBEWithMD5AndDES
  ```

- **PBE, raise the iterations (works with `legacy`):**

  ```properties
  jasypt.crypto.pbe.default.iterations=100000
  jasypt.crypto.pbe.default.legacy=PBEWithMD5AndDES:1000
  # AES-256 util encryptors (random IV on both sides):
  jasypt.crypto.pbe.aes256.iterations=100000
  jasypt.crypto.pbe.aes256.legacy=PBEWithHMACSHA512AndAES_256:1000
  ```

- **PBE, `pbe.default` -> AES-256 (change of IV layout, works with `legacy`):**

  ```properties
  jasypt.crypto.pbe.default.algorithm=PBEWithHMACSHA512AndAES_256
  jasypt.crypto.pbe.default.ivGenerator=random
  jasypt.crypto.pbe.default.legacy=PBEWithMD5AndDES::none
  ```

  New ciphertexts use AES-256 with a random IV (AES-256 PBE needs
  `ivGenerator=random`). Old `PBEWithMD5AndDES` ciphertexts still decrypt through
  the legacy entry. Its `:none` component gives it a `NoIvGenerator` instead of the
  primary's random IV generator, and the empty iteration count keeps the primary's
  (1000, unless `iterations` is also rotated; then write
  `PBEWithMD5AndDES:1000:none`). The same configuration under `pbe.basic` keeps
  the `Basic*` util encryptors' old ciphertexts readable.
  **Do not omit `:none` here:** the entry `PBEWithMD5AndDES` would inherit the
  random IV generator, read part of each old ciphertext as an IV, and fail, or
  silently return corrupted data (see "Legacy decryption fallback (PBE)"). The
  reverse rotation (an IV-less primary that must still read random-IV data) uses
  `:random`, for example
  `jasypt.crypto.pbe.default.legacy=PBEWithHMACSHA512AndAES_256::random`.
- **Password hashes, `password.basic` MD5 -> SHA-256 (works with `legacy`):**

  ```properties
  jasypt.crypto.password.basic.algorithm=SHA-256
  jasypt.crypto.password.basic.legacy=MD5
  ```

  Old MD5 hashes still verify, wrong passwords return `false`, new hashes use
  SHA-256. The same applies to the Spring Security/Acegi `PasswordEncoder`
  fallback (row 21). Other examples:
  `jasypt.crypto.password.strong.algorithm=SHA-512` with
  `jasypt.crypto.password.strong.legacy=SHA-256:100000`, or
  `jasypt.crypto.digest.default.iterations=10000` with
  `jasypt.crypto.digest.default.legacy=MD5:1000`.
- **Random generators:** `jasypt.crypto.random.salt.secureRandomAlgorithm=NativePRNG`
  and `jasypt.crypto.random.iv.secureRandomAlgorithm=NativePRNG` replace `SHA1PRNG`.
  No legacy list is needed: salts and IVs are stored with the data.
- **Swap the provider:** put a `CryptoProvider` implementation (for example one
  backed by Bouncy Castle) on the classpath with a
  `META-INF/services/org.jasypt.crypto.CryptoProvider` file that names it, or select
  it with `-Djasypt.crypto.provider=com.example.MyCryptoProvider`, or call
  `CryptoProviders.setDefault(...)` at startup. Per object, use `setCryptoProvider`
  or the Spring `crypto-provider` attribute. The provider must offer the configured
  algorithm names (for example, bcprov 1.40 has `PBEWithMD5AndDES` but neither
  `PBEWithMD5AndTripleDES` nor `PBEWithHMACSHA512AndAES_256`), and outputs of
  equivalent algorithms interoperate across providers.

Caveats:

- The PBE fallback has no integrity check (about 1 in 256 legacy ciphertexts may
  decrypt to garbage under an 8-byte block primary), and an IV layout change needs
  the entry's `ivGenerator` component (`:none` / `:random`). Re-encrypt PBE data
  under the new algorithm; do not rely on `legacy` indefinitely.
- Rotation does not re-encrypt or re-hash anything. Data stays in its old format
  until the application writes it again. Remove `legacy` entries only after all
  data has been migrated.
- The digest fallback adds the cost of every legacy configuration to each failed
  check; the digest legacy entries share the primary's salt size.
- The RFC2307 profiles **cannot be rotated**: their algorithm, iterations, salt
  size and output type are fixed by the LDAP format, and differing overrides are
  rejected. Only the provider (and a `legacy` list for checking) can change. Move
  to a different password scheme (for example `password.strong`) to strengthen
  them.
- The defaults are deliberately unchanged: nothing is rotated unless configured.

## Build-time guard

The `forbiddenapis` Maven plugin (`de.thetaphi:forbiddenapis` **3.8**, Apache-2.0,
runs on JDK 8) prevents new code from bypassing the SPI (spec +++6+++).

- **Signatures:** `jasypt/src/build/crypto-signatures.txt` forbids
  - `javax.crypto.Cipher#getInstance(**)`
  - `javax.crypto.SecretKeyFactory#getInstance(**)`
  - `java.security.MessageDigest#getInstance(**)`
  - `java.security.SecureRandom#getInstance(**)`
  - `java.security.Security#getAlgorithms(**)`
  - `javax.crypto.spec.PBEParameterSpec#<init>(**)`
  - and, as defense in depth (unused today): `javax.crypto.Mac#getInstance(**)`,
    `javax.crypto.KeyGenerator#getInstance(**)`,
    `java.security.KeyPairGenerator#getInstance(**)`.

  `(**)` matches every overload (every constructor for `<init>`). The default
  message points to `CryptoProviders.getDefault()` / `setCryptoProvider`.
- **Core (`jasypt/pom.xml`):** goal `check` (main classes only) bound to `verify`,
  execution `check-crypto-provider-bypass`. The only exemption is the class-file
  exclude `org/jasypt/crypto/*.class` (Design Decision 2, approach 1). The pattern
  is Ant-style, so `*` does not cross `/`: the classes of `org.jasypt.crypto`
  (including nested classes) are exempt, **subpackages are not**. Do not widen it;
  migrate a violating call site through the SPI instead.
- **Integration modules:** all 13 module POMs (`jasypt-spring2/3/31/4`,
  `jasypt-hibernate3/4/5`, `jasypt-springsecurity2/3/4`, `jasypt-acegisecurity`,
  `jasypt-wicket13/15`) run the same `check` at `verify` with **no exemptions**, and
  consume the signatures as the artifact attached by the core build,
  `org.jasypt:jasypt:${project.version}:crypto-signatures@txt`
  (`signaturesArtifacts`; attached by `build-helper-maven-plugin` 3.6.0 in the
  `package` phase), so standalone module builds do not depend on the repository
  layout (Design Decision 1, approach 2). The modules build against the in-repo
  core (`${project.version}`).
- Test classes are not checked (goal `testCheck` is not used), so tests may call
  JCA directly to compare results. The demo web apps and `jasypt-dist` hold no Java
  crypto code and are not guarded (optional targets).
- **Negative check:** `build-support/crypto-guard-negative-check.sh` (lifecycle
  script `guard_check`) proves the guard rejects a deliberately introduced
  `MessageDigest.getInstance("MD5")`. It never modifies the repository: each fixture
  runs `mvn -B -s build-support/maven-settings.xml -DskipTests verify` on a
  throwaway copy in a fresh `mktemp -d` directory.

  | Fixture | Content | Expected |
  |---|---|---|
  | `core-control` | core copy + fixture class in `org.jasypt.crypto` | build succeeds (copy builds, exemption works) |
  | `core-outside` | core copy + fixture in `org.jasypt.guardcheck` | rejected by forbiddenapis |
  | `core-subpackage` | core copy + fixture in `org.jasypt.crypto.guardcheck` | rejected (exemption does not cover subpackages) |
  | `module-control` | unmodified copy of `jasypt-wicket15` (`GUARD_CHECK_MODULE`) | build succeeds |
  | `module-bypass` | module copy + fixture in `org.jasypt.guardcheck` | rejected, signatures consumed as the attached artifact |

  A rejection counts only if the build fails in the forbiddenapis plugin with the
  `java.security.MessageDigest#getInstance` violation naming the fixture class.
  The module fixtures need the core jar and its `crypto-signatures@txt` artifact in
  the local repository (lifecycle `build`). Exit status 0 means every fixture met
  its expectation.

## Verification

The routing documented above is proven by these tests (all in `jasypt/src/test/java/org/jasypt/`
unless a module is named). Existing baseline tests are unchanged.

- **SPI sweep:** `crypto/CryptoProviderSweepTest` installs `RecordingCryptoProvider`
  as the global default and, for every util, Standard and Pooled class plus
  `RandomSaltGenerator`, `RandomIvGenerator`, `AlgorithmRegistry` and
  `JasyptStatelessService`, asserts that every Cipher, SecretKeyFactory,
  MessageDigest, SecureRandom, `createPBEParameterSpec` and `getAlgorithms` request
  went through the SPI with the profile's built-in algorithm. A completeness check
  scans the compiled main classes and fails if a crypto class is neither swept nor
  exempted (row 10 exemptions).
- **Per-consumer routing:** `encryption/pbe/PBEEncryptorsCryptoProviderRoutingTest`
  (all 20 PBE encryptors, all three provider routes),
  `digest/DigestersCryptoProviderRoutingTest` (every digester and password
  encryptor), `crypto/AbstractRandomGeneratorCryptoProviderTest` subclasses
  (salt/IV generators).
- **Discovery in a separate JVM (forked surefire executions in `jasypt/pom.xml`):**
  `crypto/SyspropProviderDiscoveryForkedIT` (execution
  `crypto-provider-sysprop-discovery`, `-Djasypt.crypto.provider=org.jasypt.crypto.SyspropBouncyCastleCryptoProvider`)
  and `crypto/ServiceLoaderProviderDiscoveryForkedIT` (execution
  `crypto-provider-serviceloader-discovery`, services file in
  `jasypt/src/test/serviceloader`, never on the default test classpath). Both
  resolve a Bouncy Castle-backed provider without `setDefault` and check
  interoperability with `JcaCryptoProvider` (shared `crypto/ForkedProviderDiscoveryTestSupport`).
  In-JVM discovery and failure modes: `crypto/CryptoProvidersTest`,
  `crypto/CryptoSecurityManagerTest`.
- **Provider swap interoperability:** `encryption/pbe/BouncyCastleCryptoProviderInteroperabilityTest`,
  `digest/BouncyCastleDigestInteroperabilityTest`.
- **Golden vectors (outputs unchanged):** `golden/GoldenVectorCompatibilityTest`
  replays `jasypt/src/test/resources/golden/` (generated once from the pre-SPI code,
  never regenerated).
- **Policy and rotation:** `crypto/CryptoPolicyTest`, `crypto/CryptoPolicyBuiltInProfilesTest`
  (built-in values equal the legacy constants), `crypto/AlgorithmProfileTest`,
  `encryption/pbe/PBELegacyFallbackGoldenVectorTest`,
  `encryption/pbe/PBEUtilPolicyOverrideTest`,
  `util/password/PasswordLegacyFallbackGoldenVectorTest`,
  `util/password/rfc2307/RFC2307PasswordEncryptorPolicyTest` (format-bound
  rejection), `encryption/pbe/StandardPBEByteEncryptorFixedSaltFailureTest`.
- **Spring namespace:** `CryptoAgilityNamespaceTest` (21 tests each) in
  `jasypt-spring3/src/test/java/org/jasypt/spring3/xml/encryption/`,
  `jasypt-spring31/src/test/java/org/jasypt/spring31/xml/encryption/` and
  `jasypt-spring4/src/test/java/org/jasypt/spring4/xml/encryption/`, with the
  `crypto-agility-*.xml` contexts: profile selection, explicit attribute and config
  bean precedence, sysprop override of the selected profile, validation failures,
  and `crypto-provider` on every element type and on the config beans.
- **Spring Security / Acegi fallbacks:** `FallbackEncryptorProfileTest` in
  `jasypt-springsecurity2`, `jasypt-springsecurity3`, `jasypt-springsecurity4` and
  `jasypt-acegisecurity` (both packages each): built-in `pbe.basic`/`password.basic`
  behaviour, sysprop overrides change the fallback algorithm, and the unconfigured
  PBE fallback still cannot encode.
- **Build-time guard:** forbiddenapis green in all 14 modules at `verify`, and
  `build-support/crypto-guard-negative-check.sh` (see "Build-time guard").
- **Integration modules:** their existing tests (EncryptablePropertyPlaceholderConfigurer,
  Hibernate encrypted types and the rest of `jasypt/docs/baseline-tests.md`) pass
  unchanged against the in-repo core.

## CycloneDX CBOM

A CycloneDX cryptography bill of materials (CBOM) export of this inventory stays
**optional and deferred**, as the spec says (+++1+++, Design Decision 1). This
Markdown file is the committed inventory.
