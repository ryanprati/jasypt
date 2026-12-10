# Milestone 4: Bypass Guard, Integration Modules and Inventory Completion

Status: merged (pull request #5 into `morph-main`). Depends on: Milestones 1, 2 and 3.

## Overview

This milestone closes the project. It turns on the build-time guard against bypassing the provider (spec decision 6), passes crypto-agility through to the integration modules (spec decision 9), runs the full cross-module regression (Testing Strategy 6 and 7), and finalizes the inventory (spec decision 1).

Work items:

1. **forbiddenapis guard (spec decision 6).** Add `de.thetaphi:forbiddenapis` 3.x (Apache-2.0, runs on JDK 8) bound to `verify` in `jasypt/pom.xml` and in every integration module POM: spring2/3/31/4, hibernate3/4/5, springsecurity2/3/4, acegisecurity and wicket13/15.
   - Create `jasypt/src/build/crypto-signatures.txt`. It forbids `javax.crypto.Cipher#getInstance(**)`, `javax.crypto.SecretKeyFactory#getInstance(**)`, `java.security.MessageDigest#getInstance(**)`, `java.security.SecureRandom#getInstance(**)`, `java.security.Security#getAlgorithms(**)`, `javax.crypto.spec.PBEParameterSpec#<init>(**)`, and, as defense in depth, `javax.crypto.Mac#getInstance(**)`, `javax.crypto.KeyGenerator#getInstance(**)` and `java.security.KeyPairGenerator#getInstance(**)`.
   - Only classes in `org.jasypt.crypto` are exempt.
   - Integration modules reference the same signatures file. The mechanism (relative path, or a signatures artifact attached by the core build) is a Design Decision below.
   - The demo testapps and `jasypt-dist` hold no Java crypto code, so they are optional targets.
2. **Negative check (Testing Strategy 6).** Prove the guard rejects a deliberately introduced `MessageDigest.getInstance` outside `org.jasypt.crypto`. For example, use a Maven Invoker-style test fixture or a scripted `mvn verify` on a throwaway source file that is expected to fail. Commit the mechanism so it can be repeated.
3. **Spring XML namespaces (spec decision 9).** In `jasypt-spring3`, `jasypt-spring31` and `jasypt-spring4`, add additive, default-null `profile` and `crypto-provider` (bean reference) attributes to the encryptor and digester elements.
   - The change spans the `*-encryption-1.xsd`, `EncryptorBeanDefinitionParser`/`DigesterBeanDefinitionParser` (and the config parsers where relevant), and `EncryptorFactoryBean`/`DigesterFactoryBean`.
   - The factory beans call `setCryptoProvider` (Milestones 2 and 3) and resolve `profile` through `CryptoPolicy`.
   - The existing XSD stays backward compatible, with the new attributes optional, and `spring.schemas` mappings do not change.
   - Add Spring context tests that use the new attributes. Existing tests stay unedited.
4. **Integration-module verification (Testing Strategy 7).** Rebuild every integration module against the new core snapshot through the local aggregator, and confirm the existing tests pass unchanged: EncryptablePropertyPlaceholderConfigurer, Hibernate encrypted types and the remaining baseline tests.
   - Verify that the springsecurity and acegisecurity `PBEPasswordEncoder`/`PasswordEncoder` fallbacks (`new BasicTextEncryptor()`, `new BasicPasswordEncryptor()`) and the springsecurity3/4 `TokenBasedRememberMeServices` now pick up `pbe.basic`/`password.basic` profile overrides, with no code change beyond javadoc. Add one test per springsecurity line showing that a sysprop override changes the fallback algorithm.
   - Wicket `JasyptCrypt` and the Hibernate registries are verified unchanged.
5. **Cross-cutting coverage tests (Testing Strategy 4).** Merge any duplicated recording-provider helpers from Milestones 2 and 3 into one `RecordingCryptoProvider`. Add a single sweep test that instantiates every util and Standard class and asserts that all Cipher, SecretKeyFactory, MessageDigest and SecureRandom requests went through the SPI. Confirm the `ServiceLoader` and `-Djasypt.crypto.provider` discovery paths work end to end from a separate test JVM (surefire fork) with a Bouncy Castle-backed provider.
6. **Inventory finalization (spec decision 1).** Complete the "routes through" column for every row: profile name plus `CryptoProvider` method. Add rows for the new Spring attributes. Document the configuration keys, precedence, the legacy fallback, format-bound RFC2307 profiles and how to rotate to stronger algorithms. Re-verify that the file:line references point at the refactored code. The weakness flags stay, and the defaults stay unchanged. A CycloneDX CBOM stays an optional, deferred item, as the spec says.
7. **Final regression.** Run the full aggregator build with `verify`: all baseline tests plus the golden vectors green, and forbiddenapis green in every module.

## Design Decisions

1. **Sharing the signatures file across standalone module POMs**

   **Context**: There is no parent or aggregator POM in the published build, only the optional local aggregator from Milestone 1. Each integration module must still enforce the same `crypto-signatures.txt` that lives in `jasypt/src/build/`.

   Potential approaches:
   1. Reference the file by relative path (`${project.basedir}/../jasypt/src/build/crypto-signatures.txt`) in each module's plugin configuration. Simple, but it assumes the repo layout.
   2. Attach the signatures file as a classified artifact of the core build, and use forbiddenapis `signaturesArtifacts` in each module so builds work outside the repo layout.
   3. Duplicate the file per module (rejected because it drifts).

   **Impact**: Affects reproducibility of standalone module builds and release packaging. Approach 2 is more robust for consumers building single modules.

2. **Exemption mechanism for `org.jasypt.crypto`**

   **Context**: The forbiddenapis plugin supports `excludes` patterns on class files and a `@SuppressForbidden`-style annotation. Spec decision 6 says only `org.jasypt.crypto` is exempt.

   Potential approaches:
   1. Use a class-file `excludes` pattern `org/jasypt/crypto/**` in the core POM only.
   2. Use a jasypt-internal `@SuppressForbidden` annotation applied only to classes in `org.jasypt.crypto`.

   **Impact**: Approach 1 makes the exemption impossible to widen accidentally from other packages. Approach 2 is finer-grained but could be misused elsewhere.

3. **Semantics of the Spring `profile` attribute**

   **Context**: A `profile` attribute on `encryptor`/`digester` elements could select the profile's values as defaults (lowest precedence, overridden by sibling attributes such as `algorithm`), or could replace them.

   Potential approaches:
   1. The profile supplies defaults, and explicit XML attributes win. This matches the spec's "explicit setter > policy" rule.
   2. The profile is exclusive with `algorithm`/`key-obtention-iterations`, and the parser rejects combinations.

   **Impact**: Defines the user-facing XML contract. It must stay consistent with the precedence rule implemented in Milestones 2 and 3.

## Interdependencies with Future Milestones
- None. This is the final milestone. Its outputs (guard, finalized inventory, configuration docs) are what makes later algorithm or provider rotation a configuration-only change.

## Dependencies on Previous Milestones
- Milestone 1: local aggregator POM, baseline test record, golden vectors, inventory document, `CryptoPolicy`/`CryptoProviders`.
- Milestone 2: all PBE call sites migrated (prerequisite for the guard), `setCryptoProvider` and `CryptoProviderAwarePBEConfig` used by `EncryptorFactoryBean`, `RecordingCryptoProvider`.
- Milestone 3: all digest call sites migrated (prerequisite for the guard), `setCryptoProvider` and `CryptoProviderAwareDigesterConfig` used by `DigesterFactoryBean`, RFC2307 format-bound semantics for the documentation.

## Risks
- **Guard reveals a missed call site** (Medium): For example, a JCA lookup in a class not listed in the spec inventory (the `intf/service` or `properties` packages). Migrate it through the SPI here and add it to the inventory, rather than widening the exemption.
- **forbiddenapis on legacy modules and old bytecode** (Medium): forbiddenapis checks compiled classes and needs the classpath. Old Spring/Hibernate dependency jars must resolve. Use `failOnUnresolvableSignatures=false` only for signatures that are absent on JDK 8, never for the crypto signatures themselves.
- **XSD change breaks existing Spring contexts** (Medium): New attributes are optional, and the schema location and namespace URI stay the same. Existing spring3/31/4 tests must pass unedited.
- **Compilation break** (Low): POM plugin additions and additive Spring attributes do not alter existing signatures. The aggregator `verify` build is the exit gate, and every module must compile and pass.
- **forbiddenapis plugin licensing or version** (Low): Apache-2.0. Pin a 3.x release that supports a JDK 8 runtime.

## Scope
- 14 POMs updated, one signatures file, the Spring XML namespace in 3 modules (XSD, parsers, factory beans), 6–10 new tests across modules, the negative-check fixture, and the inventory and configuration documentation.

## API Exports
- **`jasypt/src/build/crypto-signatures.txt`**: build-time bypass guard for all modules. It protects all future changes.
- **Spring XML `profile` / `crypto-provider` attributes** (spring3/31/4 encryption namespace): user-facing configuration hook.
- **Finalized `jasypt/docs/crypto-inventory.md`**: complete crypto inventory with routing and weakness flags.

## Relevant origin files
The 14 module POMs; `xml/encryption/` in spring3/31/4 and their `spring.schemas` and tests; the `src/main/java/` trees of springsecurity2/3/4, acegisecurity and wicket13/15.
