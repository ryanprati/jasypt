# Repository Analysis

## jasypt

### Type and architecture
- An open-source Java **library** (Jasypt, version `1.9.4-SNAPSHOT`, Apache-2.0) for password-based encryption and salted digests. It is not an application and has no real frontend. The `*-testapp` modules are small Spring MVC/JSP demos. `org.jasypt.web.pbeconfig.WebPBEConfigServlet` renders a simple HTML form for entering PBE passwords at startup.
- Multi-module repo. Each top-level directory has its own standalone `pom.xml`. An optional local aggregator `pom.xml` at the repo root (not deployed) builds core plus the 13 integration modules; see [Build and Compatibility Gates](build/build-and-compatibility-gates.md):
  - `jasypt`: the core. It is the only module that calls JCA/JCE.
  - `jasypt-spring2`, `jasypt-spring3`, `jasypt-spring31`, `jasypt-spring4`: encryptable property placeholders and the XML `encryption:` namespace (`xml/encryption/*FactoryBean`).
  - `jasypt-hibernate3`, `jasypt-hibernate4`, `jasypt-hibernate5` (Hibernate 5.2.5.Final): encrypted user types, `HibernatePBEEncryptorRegistry` and encrypted-password connection providers.
  - `jasypt-springsecurity2/3/4`, `jasypt-acegisecurity`: password encoders and `TokenBasedRememberMeServices`.
  - `jasypt-wicket13`, `jasypt-wicket15`: `JasyptCrypt` (Wicket `ICrypt`) with Base64 output.
  - `jasypt-spring3-testapp`, `jasypt-spring31-testapp`, `jasypt-spring4-testapp`: demo WARs.
  - `jasypt-dist`: distribution assembly.
- Legacy package aliases are duplicated (for example `org.jasypt.hibernate.*` next to `org.jasypt.hibernate3.*`, `org.jasypt.spring.*` next to `org.jasypt.spring3.*`).

### Build
- Maven. The core sets `maven-compiler-plugin` 3.6.0 with `source/target 1.6`. The toolchain is Temurin JDK 8 and Maven 3.9.
- JDK 8 is the recommended toolchain: it is the newest JDK that compiles `-target 1.6`, and `PBEWithHMACSHA512AndAES_256` needs Java 8 or later.
- Build `jasypt` with `mvn install` first, then the other modules.

### Core dependencies (`jasypt/pom.xml`)
- `com.ibm.icu:icu4j` 67.1 (optional, Unicode normalization), `javax.servlet:servlet-api` 2.4 (provided).
- Test scope: `bouncycastle:bcprov-jdk12` 140, `junit` 3.8.1, `commons-lang` 2.1.
- Base64 is vendored in `org.jasypt.contrib.org.apache.commons.codec_1_3`.

### Core crypto architecture (call sites, pre-refactor)
- `encryption/pbe/StandardPBEByteEncryptor.java` holds all cipher work:
  - Defaults are at l.140-158: `PBEWithMD5AndDES`, 1000 iterations, 8-byte salt, 16-byte IV size, with `NoIvGenerator` as the default at l.706.
  - `initialize()` (l.723-767) runs `PBEKeySpec`, `SecretKeyFactory.getInstance` and `Cipher.getInstance` in three branches: `Provider` object, provider name, or default.
  - The `PBEParameterSpec` is built at l.802, and at l.1183-1188 it is built by reflection with an `IvParameterSpec`.
  - Output layout is salt‖[iv]‖ciphertext.
  - String, BigInteger, BigDecimal and Pooled* encryptors wrap this class.
- `digest/StandardByteDigester.java` holds all hashing:
  - Defaults at l.173-181 are MD5, 1000 iterations and an 8-byte salt.
  - `MessageDigest.getInstance` is called at l.800-813 in the same three branches.
  - The iterated salted digest loop is at l.942-978. It supports invert-salt flags.
  - `StandardStringDigester` and the Pooled* digesters wrap it.
- `salt/RandomSaltGenerator.java` (l.52,76) and `iv/RandomIvGenerator.java` (l.51,72) use `SecureRandom.getInstance("SHA1PRNG")`. The fixed and zero salt/IV generators are in the same packages.
- `registry/AlgorithmRegistry.java` calls `Security.getAlgorithms`.
- Util classes hard-code algorithm literals:
  - Basic* (`PBEWithMD5AndDES`) and Strong* (`PBEWithMD5AndTripleDES`) text, binary and numeric encryptors.
  - AES256* encryptors (`PBEWithHMACSHA512AndAES_256` plus `RandomIvGenerator`).
  - `util/digest/Digester` (MD5, 1 iteration, no salt).
  - `BasicPasswordEncryptor` (MD5), `StrongPasswordEncryptor` (SHA-256, 100000 iterations, 16-byte salt) and `ConfigurablePasswordEncryptor`.
  - `util/password/rfc2307/*` (MD5/SHA-1, 1 iteration, 0 or 8-byte salt).
- There are no signing, MAC, asymmetric, KeyGenerator or `java.util.Random` uses.
- Integration modules only delegate to core. The springsecurity encoders fall back to `new BasicTextEncryptor()` and `new BasicPasswordEncryptor()`, and remember-me uses an injected `StringDigester`.

### Configuration
- Configuration is programmatic: setters, or `PBEConfig`/`DigesterConfig` implementations in `encryption/pbe/config` and `digest/config`. The `Simple*Config`, `Environment*Config` (env var or system property), `WebPBEConfig` and `WebStringPBEConfig` variants exist.
- Spring XML namespace attributes are available in spring3/31/4.
- Before the refactor there was no global configuration file.

### Hard-coded secrets
- The demo apps use the passwords `jasypt`, `something!` and `jasyptIsGreat`. See `jasypt-spring*-testapp/.../Index.java` and `jasypt-spring4-testapp/src/main/webapp/WEB-INF/spring-servlet.xml`.
- Test classes contain test passwords.
- There are no production hard-coded keys.

### Tests
- JUnit 3.8.1 is used throughout.
- About 70 test classes: 58 in `jasypt/src/test`, plus spring2 (3), spring3 (3), spring31 (1), spring4 (1) and hibernate3/4/5 (2 each).
- Core tests cover each PBE algorithm, including Bouncy Castle by provider and by provider name. They include backwards-compatibility tests (`StandardPBEStringEncryptor*BackwardsCompatibilityTest`, `StandardStringDigesterBackwardsCompatibilityTest`), threaded and pooled tests, normalization tests and util-class tests.

### External integrations and data
- There are no databases or external services in the library.
- The Hibernate modules integrate with the user's ORM at runtime.
