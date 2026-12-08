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
package org.jasypt.util.password.rfc2307;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.DigesterPolicyTestSupport;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.golden.GoldenVectorIO;
import org.jasypt.util.password.PasswordEncryptor;


/**
 * The RFC2307 password encryptors use the format-bound
 * <tt>password.rfc2307.*</tt> profiles: a configured algorithm, iteration
 * count, salt size or output type that differs from the built-in value makes
 * the first use fail, the built-in value is accepted, the golden vectors and
 * the LDAP prefix contract hold, and only the crypto provider can be swapped
 * (through the global default).
 */
public class RFC2307PasswordEncryptorPolicyTest extends DigesterPolicyTestSupport {

    private static final String PASSWORD = "jasypt";

    private static final int MD5 = 0;
    private static final int SMD5 = 1;
    private static final int SHA = 2;
    private static final int SSHA = 3;

    private static final String[] PREFIXES = { "{MD5}", "{SMD5}", "{SHA}", "{SSHA}" };
    private static final String[] CLASS_NAMES = {
        "RFC2307MD5PasswordEncryptor", "RFC2307SMD5PasswordEncryptor",
        "RFC2307SHAPasswordEncryptor", "RFC2307SSHAPasswordEncryptor"
    };
    private static final String[] PROFILES = {
        CryptoPolicy.PROFILE_PASSWORD_RFC2307_MD5, CryptoPolicy.PROFILE_PASSWORD_RFC2307_SMD5,
        CryptoPolicy.PROFILE_PASSWORD_RFC2307_SHA, CryptoPolicy.PROFILE_PASSWORD_RFC2307_SSHA
    };
    private static final String[] ALGORITHMS = { "MD5", "MD5", "SHA-1", "SHA-1" };
    private static final int[] DIGEST_SIZES = { 16, 16, 20, 20 };
    private static final int[] SALT_SIZES = { 0, 8, 0, 8 };

    private static final String[] FORMAT_BOUND_KEYS = {
        CryptoPolicy.KEY_ALGORITHM, CryptoPolicy.KEY_ITERATIONS,
        CryptoPolicy.KEY_SALT_SIZE_BYTES, CryptoPolicy.KEY_OUTPUT_TYPE
    };


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < PROFILES.length; i++) {
            clearProfileSystemProperties(PROFILES[i]);
        }
    }


    private static PasswordEncryptor create(final int type) {
        switch (type) {
            case MD5: return new RFC2307MD5PasswordEncryptor();
            case SMD5: return new RFC2307SMD5PasswordEncryptor();
            case SHA: return new RFC2307SHAPasswordEncryptor();
            default: return new RFC2307SSHAPasswordEncryptor();
        }
    }


    private static String sysprop(final int type, final String key) {
        return CryptoPolicy.toSystemPropertyName(PROFILES[type], key);
    }


    /** A value of the key that differs from the built-in value of the type. */
    private static String differingValue(final int type, final String key) {
        if (CryptoPolicy.KEY_ALGORITHM.equals(key)) {
            return ("MD5".equals(ALGORITHMS[type]) ? "SHA-1" : "MD5");
        }
        if (CryptoPolicy.KEY_ITERATIONS.equals(key)) {
            return "2";
        }
        if (CryptoPolicy.KEY_SALT_SIZE_BYTES.equals(key)) {
            return String.valueOf(SALT_SIZES[type] + 8);
        }
        return "hexadecimal";
    }


    /** The built-in value of the key for the type. */
    private static String builtInValue(final int type, final String key) {
        if (CryptoPolicy.KEY_ALGORITHM.equals(key)) {
            return ALGORITHMS[type];
        }
        if (CryptoPolicy.KEY_ITERATIONS.equals(key)) {
            return "1";
        }
        if (CryptoPolicy.KEY_SALT_SIZE_BYTES.equals(key)) {
            return String.valueOf(SALT_SIZES[type]);
        }
        return "base64";
    }


    /**
     * Asserts that the first use (checkPassword of a digest with the right
     * prefix if <tt>checkedPrefix</tt> is not null, else encryptPassword)
     * fails because of the format-bound profile.
     */
    private static void assertFormatBoundFailure(final String label, final PasswordEncryptor encryptor,
            final String checkedPrefix) {
        try {
            if (checkedPrefix != null) {
                encryptor.checkPassword(PASSWORD, checkedPrefix + "AAAAAAAAAAAAAAAAAAAAAAAA");
            } else {
                encryptor.encryptPassword(PASSWORD);
            }
            fail(label + ": override accepted");
        } catch (final EncryptionInitializationException e) {
            assertTrue(label + ": " + e.getMessage(), e.getMessage().indexOf("format-bound") >= 0);
        }
    }


    /** Asserts the prefix and the decoded (salt + digest) length of a hash. */
    private static void assertRfc2307Format(final int type, final String hash) {
        assertTrue(hash, hash.startsWith(PREFIXES[type]));
        final byte[] decoded = GoldenVectorIO.unb64(hash.substring(PREFIXES[type].length()));
        assertEquals(hash, DIGEST_SIZES[type] + SALT_SIZES[type], decoded.length);
    }


    public void testDifferingOverrideFailsOnFirstUse() throws Exception {
        for (int type = MD5; type <= SSHA; type++) {
            for (int k = 0; k < FORMAT_BOUND_KEYS.length; k++) {
                final String name = sysprop(type, FORMAT_BOUND_KEYS[k]);
                final String value = differingValue(type, FORMAT_BOUND_KEYS[k]);
                final String label = CLASS_NAMES[type] + " " + name + "=" + value;
                setSystemProperty(name, value);
                // The constructor does not resolve the profile
                final PasswordEncryptor forEncrypt = create(type);
                final PasswordEncryptor forCheck = create(type);
                assertFormatBoundFailure(label + " (encryptPassword)", forEncrypt, null);
                assertFormatBoundFailure(label + " (checkPassword)", forCheck, PREFIXES[type]);
                setSystemProperty(name, null);
            }
        }
    }


    public void testDifferingOverrideFailsEvenWithProgrammaticSetters() throws Exception {
        setSystemProperty(sysprop(SSHA, CryptoPolicy.KEY_SALT_SIZE_BYTES), "16");
        final RFC2307SSHAPasswordEncryptor ssha = new RFC2307SSHAPasswordEncryptor();
        ssha.setSaltSizeBytes(16);
        assertFormatBoundFailure("SSHA setSaltSizeBytes(16)", ssha, null);
        setSystemProperty(sysprop(MD5, CryptoPolicy.KEY_OUTPUT_TYPE), "hexadecimal");
        final RFC2307MD5PasswordEncryptor md5 = new RFC2307MD5PasswordEncryptor();
        md5.setStringOutputType("hexadecimal");
        assertFormatBoundFailure("MD5 setStringOutputType(hexadecimal)", md5, null);
    }


    public void testSameValueOverridesAreAccepted() throws Exception {
        for (int type = MD5; type <= SSHA; type++) {
            for (int k = 0; k < FORMAT_BOUND_KEYS.length; k++) {
                setSystemProperty(sysprop(type, FORMAT_BOUND_KEYS[k]),
                        builtInValue(type, FORMAT_BOUND_KEYS[k]));
            }
            final PasswordEncryptor encryptor = create(type);
            assertGoldenPasswordVectors(CLASS_NAMES[type], encryptor);
            final String hash = encryptor.encryptPassword(PASSWORD);
            assertRfc2307Format(type, hash);
            assertTrue(encryptor.checkPassword(PASSWORD, hash));
        }
    }


    public void testGoldenVectorsStillVerify() throws Exception {
        // Deterministic ({MD5}, {SHA}) outputs are compared byte for byte
        for (int type = MD5; type <= SSHA; type++) {
            assertGoldenPasswordVectors(CLASS_NAMES[type], create(type));
        }
    }


    public void testPrefixContract() throws Exception {
        for (int type = MD5; type <= SSHA; type++) {
            final PasswordEncryptor encryptor = create(type);
            final String hash = encryptor.encryptPassword(PASSWORD);
            assertRfc2307Format(type, hash);
            assertTrue(hash, encryptor.checkPassword(PASSWORD, hash));
            assertFalse(hash, encryptor.checkPassword(PASSWORD + "-wrong", hash));
        }
    }


    public void testProgrammaticSettersKeepWorking() throws Exception {
        final RFC2307SSHAPasswordEncryptor ssha = new RFC2307SSHAPasswordEncryptor();
        ssha.setSaltSizeBytes(16);
        final String sshaHash = ssha.encryptPassword(PASSWORD);
        assertTrue(sshaHash, sshaHash.startsWith("{SSHA}"));
        assertEquals(20 + 16, GoldenVectorIO.unb64(sshaHash.substring("{SSHA}".length())).length);
        assertTrue(ssha.checkPassword(PASSWORD, sshaHash));

        final RFC2307SMD5PasswordEncryptor smd5 = new RFC2307SMD5PasswordEncryptor();
        smd5.setSaltSizeBytes(4);
        final String smd5Hash = smd5.encryptPassword(PASSWORD);
        assertEquals(16 + 4, GoldenVectorIO.unb64(smd5Hash.substring("{SMD5}".length())).length);
        assertTrue(smd5.checkPassword(PASSWORD, smd5Hash));

        final RFC2307SHAPasswordEncryptor sha = new RFC2307SHAPasswordEncryptor();
        sha.setStringOutputType("hexadecimal");
        final String shaHash = sha.encryptPassword(PASSWORD);
        assertTrue(shaHash, shaHash.matches("\\{SHA\\}[0-9A-F]{40}"));
        assertTrue(sha.checkPassword(PASSWORD, shaHash));
    }


    public void testGlobalCryptoProviderServesMessageDigest() throws Exception {
        for (int type = MD5; type <= SSHA; type++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            CryptoProviders.setDefault(recorder);
            final PasswordEncryptor encryptor = create(type);
            final String hash = encryptor.encryptPassword(PASSWORD);
            assertTrue(encryptor.checkPassword(PASSWORD, hash));
            assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                    ALGORITHMS[type], "ProviderRef[default]");
            // The default random salt generator also uses the global provider
            assertTrue(CLASS_NAMES[type],
                    recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM) > 0);
            CryptoProviders.reset();
            assertGoldenPasswordVectors(CLASS_NAMES[type], encryptor);
        }
    }

}
