# Baseline Test Set (unmodified code)

This file records the tests that passed on the **unmodified** Jasypt 1.9.4-SNAPSHOT
code base (commit `3e36dab`, plus only the build scaffolding: the root aggregator
`pom.xml`, `build-support/maven-settings.xml` and the JTA spec-jar substitution
described below). Every test class listed here must stay green after each
crypto-agility refactoring step. Tests may be added, but existing tests are not edited.

## Toolchain

- JDK: Eclipse Temurin 1.8.0_514 (`source/target` unchanged, 1.6 for core)
- Maven: 3.9.11

## Command

Run from the repository root, using the local aggregator POM:

```
mvn -s build-support/maven-settings.xml -Dgpg.skip=true -Dmaven.javadoc.skip=true \
    -pl jasypt,jasypt-spring2,jasypt-spring3,jasypt-spring31,jasypt-spring4,\
jasypt-hibernate3,jasypt-hibernate4,jasypt-hibernate5,jasypt-springsecurity2,\
jasypt-springsecurity3,jasypt-springsecurity4,jasypt-acegisecurity,jasypt-wicket13,jasypt-wicket15 \
    --fail-at-end clean install verify
```

- `-Dgpg.skip=true` skips artifact signing, because the sandbox has no GPG key.
- `-Dmaven.javadoc.skip=true` skips javadoc jar generation.
- `build-support/maven-settings.xml` maps the legacy plain-HTTP repositories that Maven 3.9
  blocks (`jboss-nexus-repository`, `org.springframework.maven.milestone`) to their HTTPS
  equivalents.
- None of these change a module POM.

## Environmental facts

- `javax.transaction:jta:1.0.1B` was never published to Maven Central. Only its POM is
  there, for Sun licensing reasons. Without it, `jasypt-hibernate3` (test dependency) and
  `jasypt-acegisecurity` (transitive, provided) cannot resolve dependencies. With the
  user's approval, both modules use the API-compatible
  `org.apache.geronimo.specs:geronimo-jta_1.0.1B_spec:1.0.1` in `provided` scope instead.
  It is excluded transitively from `acegi-security` in the latter. This changes neither
  runtime nor crypto behavior. After the substitution, **all 14 modules build and pass
  on JDK 8**.
- The core compile logs "unmappable character for encoding US-ASCII" warnings for
  `NormalizationTest.java`. They are non-fatal and pre-existing.
- `jasypt-springsecurity2/3/4`, `jasypt-acegisecurity` and `jasypt-wicket13/15` have no
  tests. The baseline for them is a successful compile and install.
- The core has 58 test source files. Five of them are abstract base classes and are not
  run by surefire on their own: `AbstractPBEBigDecimalEncryptorTest`,
  `AbstractPBEBigIntegerEncryptorTest`, `AbstractPBEByteEncryptorTest`,
  `AbstractPBEStringEncryptorTest` and `AbstractPBEStringEncryptorThreadedTest`.
- The `*Test`-less helpers (`User`, `ConfigurationProperties`) in the Hibernate and Spring
  modules are fixtures, not test classes.

## Summary

**62 test classes, 88 tests, 0 failures, 0 errors, 0 skipped. BUILD SUCCESS for all 14 modules.**

| Module | Test classes | Tests | Failures | Errors | Skipped |
|---|---|---|---|---|---|
| jasypt | 53 | 54 | 0 | 0 | 0 |
| jasypt-spring2 | 2 | 8 | 0 | 0 | 0 |
| jasypt-spring3 | 2 | 9 | 0 | 0 | 0 |
| jasypt-spring31 | 1 | 7 | 0 | 0 | 0 |
| jasypt-spring4 | 1 | 7 | 0 | 0 | 0 |
| jasypt-hibernate3 | 1 | 1 | 0 | 0 | 0 |
| jasypt-hibernate4 | 1 | 1 | 0 | 0 | 0 |
| jasypt-hibernate5 | 1 | 1 | 0 | 0 | 0 |
| jasypt-springsecurity2 | 0 (no tests) | - | - | - | - |
| jasypt-springsecurity3 | 0 (no tests) | - | - | - | - |
| jasypt-springsecurity4 | 0 (no tests) | - | - | - | - |
| jasypt-acegisecurity | 0 (no tests) | - | - | - | - |
| jasypt-wicket13 | 0 (no tests) | - | - | - | - |
| jasypt-wicket15 | 0 (no tests) | - | - | - | - |

## Passing test classes

### jasypt

| Test class | Tests |
|---|---|
| `org.jasypt.digest.PooledStandardStringDigesterThreadedTest` | 1 |
| `org.jasypt.digest.StandardByteDigesterTest` | 1 |
| `org.jasypt.digest.StandardHexadecimalStringDigesterTest` | 1 |
| `org.jasypt.digest.StandardStringDigesterBackwardsCompatibilityTest` | 1 |
| `org.jasypt.digest.StandardStringDigesterInvertedSaltTest` | 1 |
| `org.jasypt.digest.StandardStringDigesterTest` | 1 |
| `org.jasypt.digest.StandardStringDigesterThreadedTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderBigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderBigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameBigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameBigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.HexadecimalPBEWithMD5AndDESStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESBigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESBigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESStringEncryptorThreadedTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESBigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESBigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeBigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeBigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeStringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40BigDecimalEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40BigIntegerEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40ByteEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40StringEncryptorTest` | 1 |
| `org.jasypt.encryption.pbe.PooledPBEWithMD5AndDESStringEncryptorThreadedTest` | 1 |
| `org.jasypt.encryption.pbe.SecondEncryptionAfterFailBehaviourTest` | 1 |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorBackwardsCompatibilityTest` | 1 |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSalt2BackwardsCompatibilityTest` | 1 |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSalt3BackwardsCompatibilityTest` | 1 |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSaltBackwardsCompatibilityTest` | 1 |
| `org.jasypt.normalization.NormalizationTest` | 1 |
| `org.jasypt.properties.EncryptablePropertiesTest` | 2 |
| `org.jasypt.util.binary.BasicBinaryEncryptorTest` | 1 |
| `org.jasypt.util.binary.StrongBinaryEncryptorTest` | 1 |
| `org.jasypt.util.digest.MessageDigesterTest` | 1 |
| `org.jasypt.util.numeric.BasicDecimalNumberEncryptorTest` | 1 |
| `org.jasypt.util.numeric.BasicIntegerNumberEncryptorTest` | 1 |
| `org.jasypt.util.numeric.StrongDecimalNumberEncryptorTest` | 1 |
| `org.jasypt.util.numeric.StrongIntegerNumberEncryptorTest` | 1 |
| `org.jasypt.util.password.BasicPasswordEncryptorTest` | 1 |
| `org.jasypt.util.password.ConfigurablePasswordEncryptorTest` | 1 |
| `org.jasypt.util.password.StrongPasswordEncryptorTest` | 1 |
| `org.jasypt.util.text.BasicTextEncryptorTest` | 1 |
| `org.jasypt.util.text.StrongTextEncryptorTest` | 1 |

### jasypt-spring2

| Test class | Tests |
|---|---|
| `org.jasypt.spring2.properties.EncryptablePropertyPlaceholderConfigurerTest` | 7 |
| `org.jasypt.spring2.test.TestSpringConfiguration` | 1 |

### jasypt-spring3

| Test class | Tests |
|---|---|
| `org.jasypt.spring.properties.EncryptablePropertyPlaceholderConfigurerTest` | 7 |
| `org.jasypt.spring3.test.TestSpringConfiguration` | 2 |

### jasypt-spring31

| Test class | Tests |
|---|---|
| `org.jasypt.spring31.properties.EncryptablePropertyPlaceholderConfigurerTest` | 7 |

### jasypt-spring4

| Test class | Tests |
|---|---|
| `org.jasypt.spring4.properties.EncryptablePropertyPlaceholderConfigurerTest` | 7 |

### jasypt-hibernate3

| Test class | Tests |
|---|---|
| `org.jasypt.hibernate3.test.TestHibernateTypes` | 1 |

### jasypt-hibernate4

| Test class | Tests |
|---|---|
| `org.jasypt.hibernate4.test.TestHibernateTypes` | 1 |

### jasypt-hibernate5

| Test class | Tests |
|---|---|
| `org.jasypt.hibernate5.test.TestHibernateTypes` | 1 |

