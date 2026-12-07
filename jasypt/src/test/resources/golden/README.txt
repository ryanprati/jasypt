JASYPT GOLDEN VECTORS
=====================

Purpose
-------
These files pin the exact cryptographic behaviour of the ORIGINAL (unmodified)
jasypt 1.9.4-SNAPSHOT code. They are the backward-compatibility regression gate
for the CryptoProvider SPI refactoring (StandardPBEByteEncryptor,
StandardByteDigester, salt/IV generators, util classes).
They are replayed by org.jasypt.golden.GoldenVectorCompatibilityTest.

  *** NEVER REGENERATE OR EDIT THESE FILES once the refactoring has started. ***
  *** If the compatibility test fails, the production code is wrong, not the  ***
  *** vectors.                                                                ***

Generator
---------
org.jasypt.golden.GoldenVectorGenerator (src/test/java, test scope only; it is
not a TestCase, so surefire never runs it). It was run ONCE, on JDK 8 (Temurin),
against the unmodified code (before any org.jasypt.crypto package existed):

  mvn -s build-support/maven-settings.xml -Dgpg.skip=true -pl jasypt test-compile
  java -cp jasypt/target/classes:jasypt/target/test-classes:<test classpath: icu4j,
       bcprov-jdk12-140, junit, commons-lang> \
       org.jasypt.golden.GoldenVectorGenerator jasypt/src/test/resources/golden

The generator self-checks every vector (decrypt/matches round trip,
determinism) before writing it. Objects are configured from the recorded
parameters by org.jasypt.golden.GoldenVectorFactory, shared by generator and test.

File format
-----------
UTF-8 text, one vector per line. Lines starting with '#' are comments; the
header line "# count=N" states the number of vectors and the test fails if the
real number differs (truncation/missing lines are detected). A missing or empty
file also fails the test.

Each vector line is TAB-separated "key=value" fields (split on the first '=');
the first field is always "id" (unique). Values never contain TAB/newline.
Keys ending in "B64" hold standard Base64 (RFC 4648, with padding) of either
raw bytes or the UTF-8 encoding of a text value. Numbers are stored with
BigInteger/BigDecimal.toString() (scale is significant for BigDecimal).
Codecs are implemented in GoldenVectorIO with plain JDK code (no jasypt classes).

Common fields:
  fixedMode   hidden   = FixedStringSaltGenerator (+ StringFixedIvGenerator if an
                         IV applies), i.e. plain salt/IV NOT included in output
              included = test helper IncludedFixedSaltIvGenerator: same fixed
                         bytes, but includePlainSalt/IvInEncryptionResults()=true
                         (pins the "salt/IV prepended to output" format and the
                         invertPositionOfPlainSaltInEncryptionResults flag)
  saltB64     fixed salt string (UTF-8; generators take the first N bytes)
  ivB64       fixed IV string, or "none" (no IV generator set => NoIvGenerator)

Files
-----
pbe.tsv (1008 vectors, deterministic)
  encryptor = byte | string | biginteger | bigdecimal (string: outputType =
  base64 | hexadecimal). Algorithms/providers:
    PBEWithMD5AndDES, PBEWithMD5AndTripleDES, PBEWithSHA1AndDESede,
    PBEWithSHA1AndRC2_40 (default JCE provider, no IV);
    PBEWithHMACSHA512AndAES_256 (default provider, StringFixedIvGenerator IV);
    PBEWITHSHA256AND128BITAES-CBC-BC (Bouncy Castle bcprov-jdk12:140, the
    algorithm used by the existing BouncyCastleByProvider*Test classes)
    by provider OBJECT (provider=object:BC, setProvider(new BouncyCastleProvider()))
    and by provider NAME (provider=name:BC, Security.addProvider + setProviderName("BC")).
  iterations 1000 (default), 1, 4096; each with its own password.
  Plaintexts: byte: empty, {0}, ASCII, all 256 byte values, UTF-8 unicode;
  string: "", "a", ASCII sentence, unicode (incl. combining char, astral emoji,
  RTL); BigInteger: 0, 1, -1, 30-digit, negative; BigDecimal: 0, 0.00, -1.5,
  3.14159265358979, -123456789.000123, 1E+10.
  Per vector: encrypt(plaintext) must equal the stored ciphertext exactly and
  decrypt(ciphertext) must equal the plaintext.
  Count: 7 alg/provider x 3 iterations x 2 fixedModes x (5 byte + 4 base64 +
  4 hex + 5 BigInteger + 6 BigDecimal) = 1008.

digest-string.tsv (1296 vectors, deterministic) - StandardStringDigester
  Full cartesian product: algorithm MD5/SHA-1/SHA-256 x iterations 1/1000/100000
  x saltSize 0/8/16 x fixedMode hidden/included x invertMsg
  (invertPositionOfSaltInMessageBeforeDigesting) true/false x invertResult
  (invertPositionOfPlainSaltInEncryptionResults) true/false x outputType
  base64/hexadecimal x 3 plaintexts ("", "jasypt", unicode with a combining
  char so NFC normalization is exercised).
  Checks: digest() equals stored, matches() true, matches(wrong) false.

digest-byte.tsv (432 vectors, deterministic) - StandardByteDigester
  Same cartesian product without outputType, 2 messages (empty, all 256 bytes).

util-random.tsv (94 vectors, random salt; produced by default constructors)
  kind=text     Basic/Strong/AES256TextEncryptor          (4 plaintexts each)
  kind=binary   Basic/Strong/AES256BinaryEncryptor        (5 each)
  kind=integer  Basic/Strong/AES256IntegerNumberEncryptor (5 each)
  kind=decimal  Basic/Strong/AES256DecimalNumberEncryptor (6 each)
  kind=password BasicPasswordEncryptor, StrongPasswordEncryptor,
                ConfigurablePasswordEncryptor (default; :SHA-1; :plainDigest;
                :SHA-256:hexadecimal), RFC2307MD5/SMD5/SHA/SSHAPasswordEncryptor
                (3 passwords each). deterministic=true marks the unsalted ones
                (plainDigest, RFC2307 MD5, RFC2307 SHA) which are ALSO compared
                byte-for-byte on encryptPassword().
  kind=pbe-string-default  StandardPBEStringEncryptor default config (4 each)
  Checks: decrypt()/checkPassword() with the stored password returns the stored
  plaintext; the wrong password does not (exception or different value);
  a fresh encrypt/decrypt round trip works.

util-digester.tsv (15 vectors, deterministic) - org.jasypt.util.digest.Digester
  algorithm default (MD5) / SHA-1 / SHA-256 x 5 byte messages; compared
  byte-for-byte (digestB64 and digestHex).

Known limitations / notes
-------------------------
- PBE passwords are ASCII only: the SunJCE PBE SecretKeyFactory rejects
  non-ASCII passwords ("InvalidKeySpecException: Password is not ASCII"), so
  non-ASCII passwords cannot be pinned for the default-provider algorithms.
  Non-ASCII content is covered through plaintexts instead.
- Vectors were generated on JDK 8 with unlimited crypto policy (default since
  8u161), which PBEWithHMACSHA512AndAES_256 requires.
