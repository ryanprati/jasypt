/*
 * =============================================================================
 * 
 *   Copyright (c) 2007-2010, The JASYPT team (http://www.jasypt.org)
 * 
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 * 
 *       http://www.apache.org/licenses/LICENSE-2.0
 * 
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 * 
 * =============================================================================
 */
package org.jasypt.crypto;

import java.lang.reflect.Field;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

import junit.framework.TestCase;

import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.commons.CommonUtils;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.salt.RandomSaltGenerator;
import org.jasypt.util.binary.AES256BinaryEncryptor;
import org.jasypt.util.binary.BasicBinaryEncryptor;
import org.jasypt.util.binary.StrongBinaryEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.numeric.AES256DecimalNumberEncryptor;
import org.jasypt.util.numeric.AES256IntegerNumberEncryptor;
import org.jasypt.util.numeric.BasicDecimalNumberEncryptor;
import org.jasypt.util.numeric.BasicIntegerNumberEncryptor;
import org.jasypt.util.numeric.StrongDecimalNumberEncryptor;
import org.jasypt.util.numeric.StrongIntegerNumberEncryptor;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307MD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SHAPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SMD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SSHAPasswordEncryptor;
import org.jasypt.util.text.AES256TextEncryptor;
import org.jasypt.util.text.BasicTextEncryptor;
import org.jasypt.util.text.StrongTextEncryptor;


/**
 * <p>
 * Built-in profile values must equal the legacy DEFAULT_* constants and the
 * literals of the util classes (see jasypt/docs/crypto-inventory.md, section
 * "CryptoPolicy profiles and keys").
 * </p>
 * <p>
 * Public constants are compared directly. Private literals are verified by
 * observable behaviour (data produced by the util class must be decrypted or
 * verified by a Standard* object configured only from the profile) and, where
 * the literal is a private static field, also by reflection.
 * </p>
 */
public class CryptoPolicyBuiltInProfilesTest extends TestCase {

    private static final String PASSWORD = "jasyptPolicyTestPassword";
    private static final String MESSAGE = "Message to be encrypted by the util classes";

    // A policy with no configuration sources: built-in values only
    private CryptoPolicy policy;


    protected void setUp() throws Exception {
        super.setUp();
        this.policy = new CryptoPolicy(null, null, null);
    }


    private static Object readPrivateStatic(final Class clazz, final String fieldName) throws Exception {
        final Field field = clazz.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.get(null);
    }


    // ---------------------------------------------------------------------
    // Profile set
    // ---------------------------------------------------------------------

    public void testProfileNames() {
        final Set<String> expected = new HashSet<String>(Arrays.asList(new String[] {
            "pbe.default", "pbe.basic", "pbe.strong", "pbe.aes256",
            "digest.default", "digest.plain",
            "password.basic", "password.strong", "password.configurable",
            "password.rfc2307.md5", "password.rfc2307.smd5",
            "password.rfc2307.sha", "password.rfc2307.ssha",
            "random.salt", "random.iv"
        }));
        assertEquals(expected, new HashSet<String>(CryptoPolicy.getProfileNames()));

        assertEquals("pbe.default", CryptoPolicy.PROFILE_PBE_DEFAULT);
        assertEquals("pbe.basic", CryptoPolicy.PROFILE_PBE_BASIC);
        assertEquals("pbe.strong", CryptoPolicy.PROFILE_PBE_STRONG);
        assertEquals("pbe.aes256", CryptoPolicy.PROFILE_PBE_AES256);
        assertEquals("digest.default", CryptoPolicy.PROFILE_DIGEST_DEFAULT);
        assertEquals("digest.plain", CryptoPolicy.PROFILE_DIGEST_PLAIN);
        assertEquals("password.basic", CryptoPolicy.PROFILE_PASSWORD_BASIC);
        assertEquals("password.strong", CryptoPolicy.PROFILE_PASSWORD_STRONG);
        assertEquals("password.configurable", CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE);
        assertEquals("password.rfc2307.md5", CryptoPolicy.PROFILE_PASSWORD_RFC2307_MD5);
        assertEquals("password.rfc2307.smd5", CryptoPolicy.PROFILE_PASSWORD_RFC2307_SMD5);
        assertEquals("password.rfc2307.sha", CryptoPolicy.PROFILE_PASSWORD_RFC2307_SHA);
        assertEquals("password.rfc2307.ssha", CryptoPolicy.PROFILE_PASSWORD_RFC2307_SSHA);
        assertEquals("random.salt", CryptoPolicy.PROFILE_RANDOM_SALT);
        assertEquals("random.iv", CryptoPolicy.PROFILE_RANDOM_IV);
    }


    public void testResolvedWithoutSourcesEqualsBuiltIn() {
        final Iterator<String> names = CryptoPolicy.getProfileNames().iterator();
        while (names.hasNext()) {
            final String name = names.next();
            final AlgorithmProfile profile = this.policy.getProfile(name);
            assertEquals(name, profile.getName());
            assertEquals(CryptoPolicy.getBuiltInProfile(name), profile);
            // legacy is empty for every built-in profile
            assertTrue(name, profile.getLegacyAlgorithms().isEmpty());
            // only the rfc2307 profiles are format-bound
            assertEquals(name, name.startsWith("password.rfc2307."), profile.isFormatBound());
        }
    }


    // ---------------------------------------------------------------------
    // PBE profiles
    // ---------------------------------------------------------------------

    private void assertPBEProfile(final String name, final String algorithm, final String ivGenerator) {
        final AlgorithmProfile profile = this.policy.getProfile(name);
        assertEquals(algorithm, profile.getAlgorithm());
        assertEquals(StandardPBEByteEncryptor.DEFAULT_KEY_OBTENTION_ITERATIONS, profile.getIterations());
        assertEquals(1000, profile.getIterations());
        assertEquals(StandardPBEByteEncryptor.DEFAULT_SALT_SIZE_BYTES, profile.getSaltSizeBytes());
        assertEquals(8, profile.getSaltSizeBytes());
        assertEquals(ivGenerator, profile.getIvGenerator());
        assertEquals(StandardPBEByteEncryptor.DEFAULT_IV_SIZE_BYTES, profile.getIvSizeBytes());
        assertEquals(16, profile.getIvSizeBytes());
        assertEquals(RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM, profile.getSecureRandomAlgorithm());
        assertEquals(StandardPBEStringEncryptor.DEFAULT_STRING_OUTPUT_TYPE, profile.getOutputType());
        assertEquals(CommonUtils.STRING_OUTPUT_TYPE_BASE64, profile.getOutputType());
        assertFalse(profile.isFormatBound());
    }


    public void testPbeDefault() {
        // StandardPBEByteEncryptor l.140-158 (constants), NoIvGenerator default in initialize()
        assertPBEProfile("pbe.default", StandardPBEByteEncryptor.DEFAULT_ALGORITHM, AlgorithmProfile.IV_GENERATOR_NONE);
        assertEquals("PBEWithMD5AndDES", CryptoPolicy.getBuiltInProfile("pbe.default").getAlgorithm());
    }


    public void testPbeBasicProfileValues() {
        // Basic{Text,Binary,IntegerNumber,DecimalNumber}Encryptor: setAlgorithm("PBEWithMD5AndDES")
        assertPBEProfile("pbe.basic", "PBEWithMD5AndDES", AlgorithmProfile.IV_GENERATOR_NONE);
    }


    public void testPbeStrongProfileValues() {
        // Strong{Text,Binary,IntegerNumber,DecimalNumber}Encryptor: setAlgorithm("PBEWithMD5AndTripleDES")
        assertPBEProfile("pbe.strong", "PBEWithMD5AndTripleDES", AlgorithmProfile.IV_GENERATOR_NONE);
    }


    public void testPbeAes256ProfileValues() {
        // AES256{Text,Binary,IntegerNumber,DecimalNumber}Encryptor:
        // setAlgorithm("PBEWithHMACSHA512AndAES_256"), setIvGenerator(new RandomIvGenerator())
        assertPBEProfile("pbe.aes256", "PBEWithHMACSHA512AndAES_256", AlgorithmProfile.IV_GENERATOR_RANDOM);
        assertEquals(RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                this.policy.getProfile("pbe.aes256").getSecureRandomAlgorithm());
    }


    private void configure(final StandardPBEByteEncryptor e, final AlgorithmProfile p) {
        e.setAlgorithm(p.getAlgorithm());
        e.setKeyObtentionIterations(p.getIterations());
        e.setPassword(PASSWORD);
        if (AlgorithmProfile.IV_GENERATOR_RANDOM.equals(p.getIvGenerator())) {
            e.setIvGenerator(new RandomIvGenerator(p.getSecureRandomAlgorithm()));
        }
    }

    private void configure(final StandardPBEStringEncryptor e, final AlgorithmProfile p) {
        e.setAlgorithm(p.getAlgorithm());
        e.setKeyObtentionIterations(p.getIterations());
        e.setPassword(PASSWORD);
        e.setStringOutputType(p.getOutputType());
        if (AlgorithmProfile.IV_GENERATOR_RANDOM.equals(p.getIvGenerator())) {
            e.setIvGenerator(new RandomIvGenerator(p.getSecureRandomAlgorithm()));
        }
    }

    private void configure(final StandardPBEBigIntegerEncryptor e, final AlgorithmProfile p) {
        e.setAlgorithm(p.getAlgorithm());
        e.setKeyObtentionIterations(p.getIterations());
        e.setPassword(PASSWORD);
        if (AlgorithmProfile.IV_GENERATOR_RANDOM.equals(p.getIvGenerator())) {
            e.setIvGenerator(new RandomIvGenerator(p.getSecureRandomAlgorithm()));
        }
    }

    private void configure(final StandardPBEBigDecimalEncryptor e, final AlgorithmProfile p) {
        e.setAlgorithm(p.getAlgorithm());
        e.setKeyObtentionIterations(p.getIterations());
        e.setPassword(PASSWORD);
        if (AlgorithmProfile.IV_GENERATOR_RANDOM.equals(p.getIvGenerator())) {
            e.setIvGenerator(new RandomIvGenerator(p.getSecureRandomAlgorithm()));
        }
    }


    private void assertDecryptableWithProfile(final String profileName, final String text,
            final byte[] binary, final BigInteger integer, final BigDecimal decimal) throws Exception {

        final AlgorithmProfile profile = this.policy.getProfile(profileName);

        final StandardPBEStringEncryptor stringEncryptor = new StandardPBEStringEncryptor();
        configure(stringEncryptor, profile);
        assertEquals(MESSAGE, stringEncryptor.decrypt(text));

        final StandardPBEByteEncryptor byteEncryptor = new StandardPBEByteEncryptor();
        configure(byteEncryptor, profile);
        assertTrue(Arrays.equals(MESSAGE.getBytes("UTF-8"), byteEncryptor.decrypt(binary)));

        final StandardPBEBigIntegerEncryptor integerEncryptor = new StandardPBEBigIntegerEncryptor();
        configure(integerEncryptor, profile);
        assertEquals(BigInteger.valueOf(1234567890L), integerEncryptor.decrypt(integer));

        final StandardPBEBigDecimalEncryptor decimalEncryptor = new StandardPBEBigDecimalEncryptor();
        configure(decimalEncryptor, profile);
        assertEquals(new BigDecimal("12345.6789"), decimalEncryptor.decrypt(decimal));

    }


    public void testPbeBasicMatchesUtilClasses() throws Exception {
        final BasicTextEncryptor text = new BasicTextEncryptor();
        text.setPassword(PASSWORD);
        final BasicBinaryEncryptor binary = new BasicBinaryEncryptor();
        binary.setPassword(PASSWORD);
        final BasicIntegerNumberEncryptor integer = new BasicIntegerNumberEncryptor();
        integer.setPassword(PASSWORD);
        final BasicDecimalNumberEncryptor decimal = new BasicDecimalNumberEncryptor();
        decimal.setPassword(PASSWORD);
        assertDecryptableWithProfile("pbe.basic",
                text.encrypt(MESSAGE),
                binary.encrypt(MESSAGE.getBytes("UTF-8")),
                integer.encrypt(BigInteger.valueOf(1234567890L)),
                decimal.encrypt(new BigDecimal("12345.6789")));
    }


    public void testPbeStrongMatchesUtilClasses() throws Exception {
        final StrongTextEncryptor text = new StrongTextEncryptor();
        text.setPassword(PASSWORD);
        final StrongBinaryEncryptor binary = new StrongBinaryEncryptor();
        binary.setPassword(PASSWORD);
        final StrongIntegerNumberEncryptor integer = new StrongIntegerNumberEncryptor();
        integer.setPassword(PASSWORD);
        final StrongDecimalNumberEncryptor decimal = new StrongDecimalNumberEncryptor();
        decimal.setPassword(PASSWORD);
        assertDecryptableWithProfile("pbe.strong",
                text.encrypt(MESSAGE),
                binary.encrypt(MESSAGE.getBytes("UTF-8")),
                integer.encrypt(BigInteger.valueOf(1234567890L)),
                decimal.encrypt(new BigDecimal("12345.6789")));
    }


    public void testPbeAes256MatchesUtilClasses() throws Exception {
        final AES256TextEncryptor text = new AES256TextEncryptor();
        text.setPassword(PASSWORD);
        final AES256BinaryEncryptor binary = new AES256BinaryEncryptor();
        binary.setPassword(PASSWORD);
        final AES256IntegerNumberEncryptor integer = new AES256IntegerNumberEncryptor();
        integer.setPassword(PASSWORD);
        final AES256DecimalNumberEncryptor decimal = new AES256DecimalNumberEncryptor();
        decimal.setPassword(PASSWORD);
        assertDecryptableWithProfile("pbe.aes256",
                text.encrypt(MESSAGE),
                binary.encrypt(MESSAGE.getBytes("UTF-8")),
                integer.encrypt(BigInteger.valueOf(1234567890L)),
                decimal.encrypt(new BigDecimal("12345.6789")));
    }


    public void testPbeDefaultMatchesStandardEncryptorDefaults() throws Exception {
        // An unconfigured StandardPBEStringEncryptor (pure defaults)
        final StandardPBEStringEncryptor defaults = new StandardPBEStringEncryptor();
        defaults.setPassword(PASSWORD);
        final String encrypted = defaults.encrypt(MESSAGE);
        final StandardPBEStringEncryptor fromProfile = new StandardPBEStringEncryptor();
        configure(fromProfile, this.policy.getProfile("pbe.default"));
        assertEquals(MESSAGE, fromProfile.decrypt(encrypted));
    }


    // ---------------------------------------------------------------------
    // Digest and password profiles
    // ---------------------------------------------------------------------

    private void assertDigestProfile(final String name, final String algorithm,
            final int iterations, final int saltSizeBytes, final String secureRandomAlgorithm,
            final String outputType, final boolean formatBound) {
        final AlgorithmProfile profile = this.policy.getProfile(name);
        assertEquals(name, algorithm, profile.getAlgorithm());
        assertEquals(name, iterations, profile.getIterations());
        assertEquals(name, saltSizeBytes, profile.getSaltSizeBytes());
        assertEquals(name, secureRandomAlgorithm, profile.getSecureRandomAlgorithm());
        assertEquals(name, outputType, profile.getOutputType());
        assertEquals(name, formatBound, profile.isFormatBound());
        // IV keys do not apply to digests: neutral values
        assertEquals(name, AlgorithmProfile.IV_GENERATOR_NONE, profile.getIvGenerator());
        assertEquals(name, 0, profile.getIvSizeBytes());
    }


    public void testDigestDefault() {
        // StandardByteDigester l.173-181
        assertDigestProfile("digest.default", StandardByteDigester.DEFAULT_ALGORITHM,
                StandardByteDigester.DEFAULT_ITERATIONS, StandardByteDigester.DEFAULT_SALT_SIZE_BYTES,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE, false);
        assertDigestProfile("digest.default", "MD5", 1000, 8, "SHA1PRNG", "base64", false);
    }


    public void testDigestPlain() throws Exception {
        // util/digest/Digester.java l.64-70: DEFAULT_ALGORITHM (public),
        // ITERATIONS = 1 and SALT_SIZE_BYTES = 0 (private); byte output only
        assertDigestProfile("digest.plain", Digester.DEFAULT_ALGORITHM, 1, 0, null, null, false);
        final AlgorithmProfile profile = this.policy.getProfile("digest.plain");
        assertEquals(readPrivateStatic(Digester.class, "ITERATIONS"), Integer.valueOf(profile.getIterations()));
        assertEquals(readPrivateStatic(Digester.class, "SALT_SIZE_BYTES"), Integer.valueOf(profile.getSaltSizeBytes()));

        // Behaviour: Digester output = single unsalted hash with the profile algorithm
        final byte[] message = MESSAGE.getBytes("UTF-8");
        final byte[] expected = MessageDigest.getInstance(profile.getAlgorithm()).digest(message);
        assertTrue(Arrays.equals(expected, new Digester().digest(message)));
    }


    private StandardStringDigester digesterFromProfile(final AlgorithmProfile profile) {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setAlgorithm(profile.getAlgorithm());
        digester.setIterations(profile.getIterations());
        digester.setSaltSizeBytes(profile.getSaltSizeBytes());
        digester.setStringOutputType(profile.getOutputType());
        if (profile.getSecureRandomAlgorithm() != null) {
            digester.setSaltGenerator(new RandomSaltGenerator(profile.getSecureRandomAlgorithm()));
        }
        return digester;
    }


    public void testPasswordBasic() {
        // util/password/BasicPasswordEncryptor.java l.67: new StandardStringDigester() (defaults)
        assertDigestProfile("password.basic", StandardByteDigester.DEFAULT_ALGORITHM,
                StandardByteDigester.DEFAULT_ITERATIONS, StandardByteDigester.DEFAULT_SALT_SIZE_BYTES,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE, false);
        final String encrypted = new BasicPasswordEncryptor().encryptPassword(PASSWORD);
        assertTrue(digesterFromProfile(this.policy.getProfile("password.basic")).matches(PASSWORD, encrypted));
    }


    public void testPasswordStrong() {
        // util/password/StrongPasswordEncryptor.java l.69-71: SHA-256, 100000, 16
        assertDigestProfile("password.strong", "SHA-256", 100000, 16,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE, false);
        final String encrypted = new StrongPasswordEncryptor().encryptPassword(PASSWORD);
        final StandardStringDigester digester = digesterFromProfile(this.policy.getProfile("password.strong"));
        assertTrue(digester.matches(PASSWORD, encrypted));
        // 16 bytes salt + 32 bytes SHA-256
        assertEquals(16 + 32, Base64.decodeBase64(encrypted.getBytes()).length);
    }


    public void testPasswordConfigurable() {
        // util/password/ConfigurablePasswordEncryptor.java l.201-205:
        // StandardByteDigester.DEFAULT_ITERATIONS / DEFAULT_SALT_SIZE_BYTES (1 / 0 with plainDigest)
        assertDigestProfile("password.configurable", StandardByteDigester.DEFAULT_ALGORITHM,
                StandardByteDigester.DEFAULT_ITERATIONS, StandardByteDigester.DEFAULT_SALT_SIZE_BYTES,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE, false);
        final String encrypted = new ConfigurablePasswordEncryptor().encryptPassword(PASSWORD);
        assertTrue(digesterFromProfile(this.policy.getProfile("password.configurable")).matches(PASSWORD, encrypted));
    }


    private void assertUnsaltedRFC2307(final AlgorithmProfile profile, final String prefix,
            final String encrypted) throws Exception {
        assertTrue(encrypted.startsWith(prefix));
        final byte[] expected =
            MessageDigest.getInstance(profile.getAlgorithm()).digest(PASSWORD.getBytes("UTF-8"));
        assertEquals(new String(Base64.encodeBase64(expected), "US-ASCII"), encrypted.substring(prefix.length()));
    }


    private void assertSaltedRFC2307(final AlgorithmProfile profile, final String prefix,
            final String encrypted) throws Exception {
        assertTrue(encrypted.startsWith(prefix));
        final byte[] decoded = Base64.decodeBase64(encrypted.substring(prefix.length()).getBytes("US-ASCII"));
        final MessageDigest md = MessageDigest.getInstance(profile.getAlgorithm());
        final int digestLength = md.getDigestLength();
        assertEquals(digestLength + profile.getSaltSizeBytes(), decoded.length);
        // Layout: digest || salt, digest = H(password || salt), single iteration
        final byte[] digest = new byte[digestLength];
        final byte[] salt = new byte[profile.getSaltSizeBytes()];
        System.arraycopy(decoded, 0, digest, 0, digestLength);
        System.arraycopy(decoded, digestLength, salt, 0, salt.length);
        md.update(PASSWORD.getBytes("UTF-8"));
        md.update(salt);
        assertTrue(Arrays.equals(digest, md.digest()));
    }


    public void testPasswordRFC2307Md5() throws Exception {
        // util/password/rfc2307/RFC2307MD5PasswordEncryptor.java l.63-65: MD5, 1, 0
        assertDigestProfile("password.rfc2307.md5", "MD5", 1, 0, null, "base64", true);
        assertUnsaltedRFC2307(this.policy.getProfile("password.rfc2307.md5"), "{MD5}",
                new RFC2307MD5PasswordEncryptor().encryptPassword(PASSWORD));
    }


    public void testPasswordRFC2307Smd5() throws Exception {
        // util/password/rfc2307/RFC2307SMD5PasswordEncryptor.java l.66-68: MD5, 1, 8
        assertDigestProfile("password.rfc2307.smd5", "MD5", 1, 8,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM, "base64", true);
        assertSaltedRFC2307(this.policy.getProfile("password.rfc2307.smd5"), "{SMD5}",
                new RFC2307SMD5PasswordEncryptor().encryptPassword(PASSWORD));
    }


    public void testPasswordRFC2307Sha() throws Exception {
        // util/password/rfc2307/RFC2307SHAPasswordEncryptor.java l.63-65: SHA-1, 1, 0
        assertDigestProfile("password.rfc2307.sha", "SHA-1", 1, 0, null, "base64", true);
        assertUnsaltedRFC2307(this.policy.getProfile("password.rfc2307.sha"), "{SHA}",
                new RFC2307SHAPasswordEncryptor().encryptPassword(PASSWORD));
    }


    public void testPasswordRFC2307Ssha() throws Exception {
        // util/password/rfc2307/RFC2307SSHAPasswordEncryptor.java l.66-68: SHA-1, 1, 8
        assertDigestProfile("password.rfc2307.ssha", "SHA-1", 1, 8,
                RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM, "base64", true);
        assertSaltedRFC2307(this.policy.getProfile("password.rfc2307.ssha"), "{SSHA}",
                new RFC2307SSHAPasswordEncryptor().encryptPassword(PASSWORD));
    }


    // ---------------------------------------------------------------------
    // Random profiles
    // ---------------------------------------------------------------------

    private void assertRandomProfile(final String name, final String secureRandomAlgorithm) {
        final AlgorithmProfile profile = this.policy.getProfile(name);
        assertEquals(secureRandomAlgorithm, profile.getSecureRandomAlgorithm());
        // Other keys do not apply: neutral values
        assertNull(profile.getAlgorithm());
        assertEquals(0, profile.getIterations());
        assertEquals(0, profile.getSaltSizeBytes());
        assertEquals(AlgorithmProfile.IV_GENERATOR_NONE, profile.getIvGenerator());
        assertEquals(0, profile.getIvSizeBytes());
        assertNull(profile.getOutputType());
        assertFalse(profile.isFormatBound());
    }


    public void testRandomSalt() {
        // salt/RandomSaltGenerator.java l.52
        assertRandomProfile("random.salt", RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM);
        assertRandomProfile("random.salt", "SHA1PRNG");
    }


    public void testRandomIv() {
        // iv/RandomIvGenerator.java l.51
        assertRandomProfile("random.iv", RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM);
        assertRandomProfile("random.iv", "SHA1PRNG");
    }

}
