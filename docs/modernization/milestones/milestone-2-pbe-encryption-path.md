# Milestone 2: PBE Encryption Path Through CryptoProvider

Status: merged (pull request #3 into `morph-main`). Depends on: Milestone 1.

## Overview

This milestone moves every password-based encryption operation onto the SPI from Milestone 1. Spec decisions 2, 3, 4 and 5 define the target. The digest/password track (Milestone 3) touches a disjoint set of classes, so the two milestones run in parallel.

Work items:

1. **`StandardPBEByteEncryptor`.** Replace the three-branch `SecretKeyFactory.getInstance`/`Cipher.getInstance` block in `initialize()` (l.723-767) with `cryptoProvider.getSecretKeyFactory(alg, providerRef)` and `getCipher(...)` ×2. `ProviderRef` is built from the existing `provider`/`providerName` fields.
   - Replace the `PBEParameterSpec` construction (l.802) and the reflective IV path (l.1183-1188) with `cryptoProvider.createPBEParameterSpec(salt, iterations, ivOrNull)`.
   - `Cipher.init`/`doFinal` and the salt‖[iv]‖ciphertext layout stay byte-identical. Exception translation stays the same, including the deliberately opaque `EncryptionOperationNotPossibleException`.
   - Defaults (algorithm, iterations, salt generator, IV generator) now come from the `pbe.default` profile when neither a setter nor a `PBEConfig` value is present. That gives setter/config > sysprop > env > file > built-in. The provider is called only inside `initialize()`, so the per-instance lifecycle and synchronization do not change.
2. **Per-instance provider override (spec decision 4).** Add `setCryptoProvider(CryptoProvider)` to `StandardPBEByteEncryptor`, `StandardPBEStringEncryptor`, `StandardPBEBigIntegerEncryptor` and `StandardPBEBigDecimalEncryptor`, and propagate it through `PooledPBEByteEncryptor`, `PooledPBEStringEncryptor`, `PooledPBEBigIntegerEncryptor` and `PooledPBEBigDecimalEncryptor`. Add the optional `CryptoProviderAwarePBEConfig` interface. `SimplePBEConfig` (and therefore its Environment, Web and String subclasses) implements it with a default-null provider. Existing third-party `PBEConfig` implementers keep compiling.
3. **Legacy fallback (spec decision 5).** The `pbe.*` profiles have a `legacy` list, empty by default. `decrypt()` tries the primary configuration first. Only on `EncryptionOperationNotPossibleException` does it try each legacy entry in order, using lazily initialized secondary ciphers that share the same password, salt generator and IV generator. With an empty list, the code path and the thrown exception are identical to today. `encrypt()` always uses the primary configuration.
4. **Util classes (spec decision 3).** Replace hard-coded literals with profile lookups:
   - `BasicTextEncryptor`, `BasicBinaryEncryptor`, `BasicIntegerNumberEncryptor` and `BasicDecimalNumberEncryptor` use `pbe.basic`.
   - The four `Strong*` classes use `pbe.strong`.
   - The four `AES256*` classes use `pbe.aes256`, which includes the IV generator type `random` and an IV size of 16.

   Built-in values reproduce today's literals exactly.
5. **Tests.**
   - Every existing PBE test stays green unedited: per-algorithm, Bouncy Castle by provider and provider name, threaded, pooled, `SecondEncryptionAfterFailBehaviourTest`, the `*BackwardsCompatibilityTest` classes and the util text/binary/numeric tests.
   - The PBE portion of `GoldenVectorCompatibilityTest` stays green.
   - New: `RecordingCryptoProvider` (a test helper) asserts that every Cipher, SecretKeyFactory and PBE-parameter-spec request from each Standard, Pooled and util encryptor goes through the SPI.
   - New: a Bouncy Castle-backed `CryptoProvider` encrypts and the JCA provider decrypts, and the other way round.
   - New: legacy-fallback tests. Rotate `pbe.default` by sysprop to `PBEWithMD5AndTripleDES` with legacy `PBEWithMD5AndDES` and decrypt the old golden ciphertext. With an empty legacy list, the same exception is raised as today.
   - New: policy-override tests on util classes (sysprop changes `pbe.aes256` iterations; an explicit setter still wins).
6. **Inventory.** Fill the "routes through" column for inventory rows 1–4 and 11–13.

## Design Decisions

1. **How profile defaults are injected without changing explicit-setter semantics**

   **Context**: `StandardPBEByteEncryptor` tracks `algorithmSet`, `iterationsSet` and similar flags, and lets `PBEConfig` values override defaults only when no setter was called. Profile defaults have to slot into the lowest precedence level without disturbing that logic, and without changing values seen by code that reads the public `DEFAULT_*` constants.

   Potential approaches:
   1. Resolve the `pbe.default` profile at the start of `initialize()` and use its values wherever the code now falls back to the `DEFAULT_*` constants.
   2. Resolve the profile in the constructor and pre-populate the fields without setting the `*Set` flags.
   3. Wrap the profile as an internal low-precedence `PBEConfig` and merge it with the existing config-resolution code.

   **Impact**: Determines whether a sysprop set after construction but before `initialize()` takes effect. The same pattern is mirrored by Milestone 3 for digesters, so the two milestones should stay consistent.

2. **Util class wiring: profile at construction vs. at first use**

   **Context**: Util classes call `setAlgorithm(...)` on an internal `StandardPBE*Encryptor` in their constructors. If they keep doing that with the profile value, the value counts as an *explicit setter*, which outranks a later `PBEConfig`. Util classes expose no config, though, so the effect is limited.

   Potential approaches:
   1. Read the profile in the constructor and call the setters (simplest, same observable behavior).
   2. Pass a profile name into the Standard encryptor, for example through a package-private `setProfile`, so the profile becomes the default layer.

   **Impact**: Affects how much new API is introduced and whether Milestone 4's Spring `profile` attribute can reuse the same mechanism.

3. **Legacy fallback cipher management**

   **Context**: Decryption with legacy configurations needs extra initialized `Cipher`/`SecretKey` pairs. They must respect the current synchronization model and must not change failure timing for the primary path.

   Potential approaches:
   1. Lazily build an internal `StandardPBEByteEncryptor` per legacy entry (reuses all logic, the simplest correct option).
   2. Keep parallel arrays of ciphers inside the same instance.

   **Impact**: Approach 1 keeps the primary code path untouched. Pooled encryptors get fallback for free because each pooled member is a Standard encryptor.

## Interdependencies with Future Milestones
- Milestone 4 uses `setCryptoProvider` on the PBE encryptors and `CryptoProviderAwarePBEConfig` for the additive Spring XML `crypto-provider`/`profile` attributes on `EncryptorFactoryBean`. It relies on this milestone having removed every direct `Cipher`/`SecretKeyFactory` lookup outside `org.jasypt.crypto`, so the forbiddenapis guard can be switched on.
- Milestone 4 uses `RecordingCryptoProvider` for the cross-module coverage test.

## Dependencies on Previous Milestones
- Milestone 1: `CryptoProvider`, `ProviderRef`, `JcaCryptoProvider`, `CryptoProviders`, `CryptoPolicy` with the `pbe.*` profiles, `RandomIvGenerator`/`RandomSaltGenerator` already on the SPI, PBE golden vectors, inventory document.

## Risks
- **Byte-level output drift** (High): Any change to parameter-spec construction, salt/IV ordering or Base64 handling breaks existing ciphertexts. The deterministic golden vectors and the existing BackwardsCompatibility tests must pass on every commit. Do not touch the encrypt/decrypt byte assembly code.
- **Java 8 AES PBE IV handling** (High): The reflective `PBEParameterSpec(byte[], int, AlgorithmParameterSpec)` constructor (the fix for the 7u261 regression) must behave exactly as before inside `JcaCryptoProvider.createPBEParameterSpec`, including the no-IV path for DES-based algorithms. AES256 golden vectors and `AES256*` util tests guard this.
- **Compilation break** (Medium): New methods are additive, and `CryptoProviderAwarePBEConfig` is a separate optional interface, so existing `PBEConfig` implementers (including integration modules and users) compile unchanged. Build `jasypt-spring*` and `jasypt-hibernate*` against the snapshot before closing the milestone.
- **Thread-safety regression in pooled or threaded use** (Medium): Lookups happen only in `initialize()`. The legacy fallback must take the same lock as the primary decrypt. The existing threaded tests cover this.
- **Legacy fallback masking errors** (Low): Fallback runs only when legacy is non-empty. Re-throw the original opaque exception if every attempt fails.

## Scope
- About 20 production classes modified (Standard/Pooled PBE encryptors, PBE config, 12 util encryptors), plus 4–6 new test classes.

## API Exports
- **`setCryptoProvider(CryptoProvider)` on Standard and Pooled PBE encryptors**: per-instance provider override. Consumed by: 4.
- **`org.jasypt.encryption.pbe.config.CryptoProviderAwarePBEConfig`**: optional config extension carrying a provider. Consumed by: 4.
- **PBE legacy fallback semantics** (profile `legacy` key): documented behavior for algorithm rotation. Consumed by: 4 (documentation and inventory).
- **`RecordingCryptoProvider` test helper** (core test sources): consumed by: 4. Milestone 3 runs in parallel and does not depend on this milestone, so it may add an equivalent helper. Milestone 4 merges any duplicates.

## Relevant origin files
`encryption/pbe/`, `encryption/pbe/config/`, `util/text/`, `util/binary/`, `util/numeric/`, `properties/PropertyValueEncryptionUtils.java`, and the matching test packages under `jasypt/src/test/java/org/jasypt/`.
