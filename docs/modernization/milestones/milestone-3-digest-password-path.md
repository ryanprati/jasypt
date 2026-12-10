# Milestone 3: Digest and Password Hashing Path Through CryptoProvider

Status: merged (pull request #4 into `morph-main`). Depends on: Milestone 1.

## Overview

This milestone moves every hashing operation onto the SPI from Milestone 1. Spec decisions 2, 3, 4 and 5 define the target. It touches only the `digest` and `util/digest`/`util/password` packages, so it runs in parallel with the PBE track (Milestone 2).

Work items:

1. **`StandardByteDigester`.** Replace the three-branch `MessageDigest.getInstance` block (l.800-813) with `cryptoProvider.getMessageDigest(alg, providerRef)`. Keep the existing `NoSuchAlgorithmException` → `EncryptionInitializationException` translation and the messages.
   - The iterated salted hashing loop (l.942-978) is not changed: salt‖msg or msg‖salt per the invert flags, then N-1 rehashes.
   - Defaults (algorithm, iterations, salt size, salt generator) come from the `digest.default` profile when no setter or `DigesterConfig` value is present. That gives setter/config > sysprop > env > file > built-in.
2. **Per-instance provider override (spec decision 4).** Add `setCryptoProvider(CryptoProvider)` to `StandardByteDigester` and `StandardStringDigester`, and propagate it through `PooledByteDigester` and `PooledStringDigester`. Add the optional `CryptoProviderAwareDigesterConfig` interface, implemented by `SimpleDigesterConfig` (and therefore its Environment and String subclasses) with a default-null provider.
3. **Legacy fallback for `matches()` (spec decision 5).** When a `digest.*` or `password.*` profile has a non-empty `legacy` list, `matches()` tries the primary configuration first, then each legacy entry, through lazily built internal digesters. With an empty list, behavior and exceptions are unchanged. `digest()` always uses the primary configuration.
4. **Util classes (spec decision 3).**
   - `util/digest/Digester` uses `digest.plain` (MD5, 1 iteration, salt 0).
   - `BasicPasswordEncryptor` uses `password.basic`, and `StrongPasswordEncryptor` uses `password.strong` (SHA-256, 100000 iterations, 16-byte salt).
   - `ConfigurablePasswordEncryptor` uses `password.configurable` for its defaults and its plain-digest toggle.
   - `RFC2307MD5PasswordEncryptor`, `RFC2307SMD5PasswordEncryptor`, `RFC2307SHAPasswordEncryptor` and `RFC2307SSHAPasswordEncryptor` use `password.rfc2307.*`.
5. **RFC2307 format-bound handling (spec decision 3).** The spec allows two options: reject overrides that would break the `{MD5}`/`{SMD5}`/`{SHA}`/`{SSHA}` prefix contract, or document them as format-bound. The choice is a Design Decision below. Whichever is chosen, the inventory and javadoc must say so explicitly.
6. **Tests.**
   - Every existing digest and password test stays green unedited: `StandardByteDigesterTest`, `StandardStringDigester*Test` (including inverted-salt, hex, threaded, pooled and BackwardsCompatibility), `MessageDigesterTest`, the util password tests and the normalization tests.
   - The digest and password portion of `GoldenVectorCompatibilityTest` stays green.
   - New: a recording provider asserts that every `MessageDigest` request from the Standard, Pooled and util digesters and password encryptors goes through the SPI. Reuse Milestone 2's `RecordingCryptoProvider` if it is already merged; otherwise add an equivalent helper in `org.jasypt.crypto` test sources.
   - New: a Bouncy Castle-provider digest equals the JCA digest for MD5, SHA-1 and SHA-256.
   - New: legacy fallback. Rotate `password.basic` to SHA-256 with legacy MD5, and old golden hashes still `matches()`.
   - New: RFC2307 override rejection or documentation tests.
7. **Inventory.** Fill the "routes through" column for inventory rows 5–7 and 14–18.

## Design Decisions

1. **RFC2307 override policy**

   **Context**: The RFC2307 encryptors emit LDAP-prefixed hashes whose prefix names the algorithm. Spec decision 3 allows either rejecting algorithm overrides for these profiles or documenting them as "format-bound". Overrides to iterations or salt size would also make the output non-standard.

   Potential approaches:
   1. Mark the `password.rfc2307.*` profiles as format-bound in `CryptoPolicy`. If an algorithm, iterations or salt-size override is found, `initialize()` throws `EncryptionInitializationException` with a clear message. Only the provider stays swappable.
   2. Ignore overrides for format-bound profiles and log a warning.
   3. Allow overrides and document that the output is no longer RFC2307-compliant.

   **Impact**: Approach 1 is the safest reading of the spec ("must reject … or document"). It defines how Milestone 4 documents format-bound profiles in the inventory.

2. **Consistency with PBE default-injection pattern**

   **Context**: Milestone 2 chooses how profile defaults enter `StandardPBEByteEncryptor` without disturbing the `*Set` flags. `StandardByteDigester` has the same structure, with config merging in `initialize()`.

   Potential approaches:
   1. Mirror whichever approach Milestone 2 records: resolve the profile in `initialize()` where the code now falls back to `DEFAULT_*`.
   2. Choose independently, if the digester's config merge differs materially.

   **Impact**: Keeps one mental model for "explicit setter/config > policy". Inconsistent precedence between encryptors and digesters would be a user-visible defect.

3. **Legacy matching cost**

   **Context**: `matches()` with legacy entries may run expensive iterated hashes (for example 100000 iterations) several times for a wrong password.

   Potential approaches:
   1. Try legacy entries sequentially, and document the cost.
   2. Use a profile-specific detection heuristic (for example the digest length) to pick the candidate configuration.

   **Impact**: Approach 1 is simplest and safe because legacy is empty by default. Approach 2 can leak timing information and is not recommended.

## Interdependencies with Future Milestones
- Milestone 4 uses `setCryptoProvider` on the digesters and `CryptoProviderAwareDigesterConfig` for the additive Spring XML `crypto-provider`/`profile` attributes on `DigesterFactoryBean`. It relies on this milestone having removed every direct `MessageDigest` lookup outside `org.jasypt.crypto` before forbiddenapis is enabled.
- The springsecurity, acegisecurity and remember-me modules (verified in Milestone 4) get profile-driven defaults through `BasicPasswordEncryptor`/`StringDigester`.

## Dependencies on Previous Milestones
- Milestone 1: `CryptoProvider`, `ProviderRef`, `CryptoProviders`, `CryptoPolicy` with the `digest.*`/`password.*` profiles, `RandomSaltGenerator` on the SPI, digest and password golden vectors, inventory document.

## Risks
- **Hash output drift** (High): Any change to the salt position, the iteration loop or Unicode normalization breaks stored password hashes. Do not modify the loop. Deterministic digest golden vectors and `StandardStringDigesterBackwardsCompatibilityTest` must stay green on every commit.
- **`ConfigurablePasswordEncryptor` plain-digest toggle semantics** (Medium): `setPlainDigest(true)` currently forces 1 iteration and salt 0. The profile must not override an explicit toggle. Add a dedicated test.
- **Compilation break** (Medium): All changes are additive, and `CryptoProviderAwareDigesterConfig` is optional, so existing `DigesterConfig` implementers compile. Rebuild the springsecurity and acegisecurity modules against the snapshot before closing.
- **Concurrent edits with Milestone 2** (Low): The shared files are `docs/crypto-inventory.md` and possibly the test helper. Edit only the inventory rows this milestone owns. Milestone 4 reconciles helper duplicates.

## Scope
- About 15 production classes modified (Standard/Pooled digesters, digester config, `Digester`, 3 password encryptors, 4 RFC2307 encryptors), plus 4–6 new test classes.

## API Exports
- **`setCryptoProvider(CryptoProvider)` on Standard and Pooled digesters**: per-instance provider override. Consumed by: 4.
- **`org.jasypt.digest.config.CryptoProviderAwareDigesterConfig`**: optional config extension carrying a provider. Consumed by: 4.
- **Format-bound profile semantics for `password.rfc2307.*`**: documented in javadoc and the inventory. Consumed by: 4.
- **Digest/password legacy fallback semantics**: consumed by: 4 (documentation and inventory).

## Relevant origin files
`digest/`, `digest/config/`, `util/digest/Digester.java`, `util/password/`, `util/password/rfc2307/`, `normalization/`, and the matching test packages under `jasypt/src/test/java/org/jasypt/`.
