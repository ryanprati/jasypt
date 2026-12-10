# PBE Encryptor Wiring

How the PBE encryptors in `org.jasypt.encryption.pbe` consume the SPI and the policy described in [Crypto SPI and Policy Contracts](crypto-spi-and-policy.md). All the logic lives in `StandardPBEByteEncryptor`. The String, BigInteger and BigDecimal encryptors and the four Pooled encryptors only delegate to it, and each pool member is a clone of it.

## Profile defaults: resolved at the start of `initialize()`

- The encryptor reads its profile (`pbe.default` unless `setProfile` named another `pbe.*` profile) once, at the start of the synchronized `initialize()`. A system property set after construction but before the first `initialize()`/`encrypt()`/`decrypt()` therefore still applies. One set after initialization is ignored.
- The profile only fills values that no setter and no `PBEConfig` supplied: algorithm, iterations, IV generator, legacy list, and the initial salt and IV sizes. The existing `*Set` flags and config-merge logic are unchanged, so the precedence is setter/config > sysprop > env > file > built-in.
- For block ciphers the block size still overrides the salt and IV sizes, so the profile's `saltSizeBytes`/`ivSizeBytes` only matter for stream ciphers such as RC4.
- The default salt generator is a `RandomSaltGenerator` driven by the `random.salt` profile, and `ivGenerator=random` gives a `RandomIvGenerator` driven by `random.iv`. The PBE profile's own `secureRandomAlgorithm` key is not read.
- The digesters use the same pattern; see [Digester and Password Encryptor Wiring](digest-wiring.md).

## `setProfile(String)`: the profile as the default layer

- Public on the four Standard and four Pooled encryptors. It accepts only existing `pbe.*` profile names and throws `AlreadyInitializedException` after initialization.
- The util classes (`Basic*`, `Strong*`, `AES256*` text/binary/number encryptors) call `setProfile(pbe.basic | pbe.strong | pbe.aes256)` instead of setting an algorithm and IV generator. So the profile is a default, not an explicit setter, and its `legacy` list applies to them too.
- The Spring XML `profile` attribute builds on the same method.

## Per-instance CryptoProvider

- Precedence: `setCryptoProvider(p)` > `CryptoProviderAwarePBEConfig.getCryptoProvider()` (non-null) > `CryptoProviders.getDefault()`. It is resolved in `initialize()`, and `setCryptoProvider(null)` clears the explicit setting.
- `CryptoProviderAwarePBEConfig` is an optional extension of `PBEConfig`, so existing `PBEConfig` implementers compile unchanged. `SimplePBEConfig` and its subclasses implement it with a null default.
- The resolved provider serves the `SecretKeyFactory`, both `Cipher`s and every `createPBEParameterSpec` call. The fixed-salt spec gets a null IV. The per-message spec gets the IV unchanged, including the empty array from `NoIvGenerator`.
- The default salt and IV generators that the encryptor creates itself are built with `RandomSaltGenerator(alg, provider)` / `RandomIvGenerator(alg, provider)`, so a custom provider never makes the encryptor touch the global default. Generators supplied by the user are left alone.
- Clones (pools) and legacy encryptors receive the resolved provider, the profile name and the resolved legacy list. Both are configured by one private helper, `copyConfigurationTo(target, password)`; legacy encryptors then override only the algorithm, iterations, (empty) legacy list and, when the entry has an IV component, the IV generator (built by the same `createDefaultIvGenerator(type, provider)` the primary uses). A new configuration property on `StandardPBEByteEncryptor` must be added to that helper, not to each call site.

## Legacy decryption fallback

- One internal `StandardPBEByteEncryptor` per legacy entry. Each is created uninitialized inside `initialize()`, before the password is cleaned, and initialized on first use. It shares the primary's password, salt and IV generators, provider settings and CryptoProvider. An entry without `:iterations` uses the primary's iteration count.
- **IV layout across rotations:** an entry without an IV component inherits the primary's IV generator. Rotating to an IV-using primary (`ivGenerator=random`, e.g. AES) therefore needs `legacy=PBEWithMD5AndDES::none` for old IV-less data; without `:none` the legacy entry reads the first ciphertext block as an IV and can return corrupted plaintext instead of failing (PBE has no integrity check). The reverse case uses `::random`.
- **Password retention:** because legacy encryptors initialize lazily, each keeps its own `char[]` password copy until its first fallback use cleans it. This applies only with a non-empty legacy list and is documented in the `StandardPBEByteEncryptor` class Javadoc.
- `decrypt()` calls the primary first, and tries the entries in order only on `EncryptionOperationNotPossibleException`. Failures of legacy entries, including initialization failures, are swallowed, and the primary's original exception is re-thrown. With an empty list nothing is created and the failure is the same as before. `encrypt()` never uses the legacy entries.
- **Limitation:** PBE output has no integrity check. A legacy ciphertext that happens to pass the primary cipher's padding check (about 1 in 256 for 8-byte block ciphers) is returned as garbage without trying the legacy entries. Tests must use fixed inputs so they cannot flake on this, and rotation guidance should recommend re-encrypting data.
- **Fixed-salt decrypt cipher reset:** with a fixed salt and no IV, the decrypt cipher is initialized once. After a failed `doFinal` it is re-initialized before the same exception is re-thrown, because SunJCE can keep stale chaining state (JDK bug 4501868) and corrupt the next decryption. The fallback makes such failures routine.
  - **Accepted design decision (Milestone 2 review):** the reset runs on the primary path for every fixed-salt encryptor, even with an empty legacy list. This is an approved deviation from the Milestone 2 wording "with an empty list, the code path ... identical to today". Gating it on legacy participation would bring back silent plaintext corruption for fixed-salt users without a legacy list. Successful outputs, the byte layout and the opaque `EncryptionOperationNotPossibleException` are unchanged. Do not gate or remove the reset; `StandardPBEByteEncryptorFixedSaltFailureTest` guards it.

## Tests that prove the wiring

These are in `jasypt/src/test/java/org/jasypt/`:

- `encryption/pbe/PBEEncryptorsCryptoProviderRoutingTest`: data-driven over all 20 PBE encryptors, covering all three injection routes.
- `encryption/pbe/BouncyCastleCryptoProviderInteroperabilityTest`: provider swap. In bcprov 1.40 only `PBEWithMD5AndDES` has the same name as in SunJCE. `PBEWithMD5AndTripleDES` and AES_256 do not exist in BC 1.40.
- `encryption/pbe/PBELegacyFallbackGoldenVectorTest` and `encryption/pbe/PBEUtilPolicyOverrideTest`: rotation and override behavior against the golden vectors.
- Shared fixture: `encryption/pbe/PBEEncryptorDelegationTestSupport` (also holds the `decrypts(target, encrypted, expected)` helper). Generator tests share `crypto/AbstractRandomGeneratorCryptoProviderTest`. Test-scope providers: `crypto/RecordingCryptoProvider`, `crypto/FailingCryptoProvider`, `crypto/BouncyCastleCryptoProvider`.
