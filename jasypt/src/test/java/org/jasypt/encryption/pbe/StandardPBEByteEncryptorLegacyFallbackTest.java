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
package org.jasypt.encryption.pbe;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.commons.CommonUtils;
import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * Tests the legacy decryption fallback (profile <tt>legacy</tt> key) of
 * {@link StandardPBEByteEncryptor}.
 * <p>
 * Decrypting with a wrong key may pass the padding check by chance, so all
 * the ciphertexts decrypted here are deterministic (fixed salt, prepended
 * so that random-salt decryptors read it from the message): a test either
 * always passes or always fails.
 * </p>
 */
public class StandardPBEByteEncryptorLegacyFallbackTest extends TestCase {

    private static final String PASSWORD = "A password";
    private static final String SALT = "abcdefgh";
    private static final byte[] MESSAGE = "This is a test message".getBytes();

    private static final String SYSPROP_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_LEGACY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_LEGACY);
    private static final String SYSPROP_STRONG_LEGACY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_STRONG, CryptoPolicy.KEY_LEGACY);

    private static final String[] SYSPROPS = {
        SYSPROP_ALGORITHM,
        SYSPROP_LEGACY,
        SYSPROP_STRONG_LEGACY,
        CryptoProviders.SYSTEM_PROPERTY_PROVIDER
    };

    private final Map<String,String> savedSysprops = new HashMap<String,String>();


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < SYSPROPS.length; i++) {
            this.savedSysprops.put(SYSPROPS[i], System.getProperty(SYSPROPS[i]));
            System.clearProperty(SYSPROPS[i]);
        }
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        final Iterator<Map.Entry<String,String>> iter = this.savedSysprops.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<String,String> entry = iter.next();
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        this.savedSysprops.clear();
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    private static StandardPBEByteEncryptor encryptor(final String algorithm, final int iterations) {
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setAlgorithm(algorithm);
        encryptor.setKeyObtentionIterations(iterations);
        return encryptor;
    }


    /*
     * Deterministic salt || ciphertext, readable by any encryptor using a
     * salt generator that includes the plain salt (8-byte block ciphers).
     */
    private static byte[] legacyCiphertext(final String algorithm, final int iterations) {
        final StandardPBEByteEncryptor encryptor = encryptor(algorithm, iterations);
        encryptor.setSaltGenerator(new StringFixedSaltGenerator(SALT));
        return CommonUtils.appendArrays(SALT.getBytes(), encryptor.encrypt(MESSAGE));
    }


    private static void assertDecryptionFails(
            final StandardPBEByteEncryptor encryptor, final byte[] encrypted) {
        try {
            encryptor.decrypt(encrypted);
            fail("Decryption should have failed");
        } catch (final EncryptionOperationNotPossibleException e) {
            // The same opaque exception as the primary configuration raises
            assertNull(e.getMessage());
            assertNull(e.getCause());
        }
    }


    public void testRotatedAlgorithmDecryptsLegacyCiphertext() throws Exception {
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);

        System.setProperty(SYSPROP_ALGORITHM, "PBEWithMD5AndTripleDES");
        System.setProperty(SYSPROP_LEGACY, "PBEWithMD5AndDES");

        final StandardPBEByteEncryptor rotated = new StandardPBEByteEncryptor();
        rotated.setPassword(PASSWORD);
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacyEncrypted)));

        // encrypt() always uses the primary configuration
        final byte[] newEncrypted = rotated.encrypt(MESSAGE);
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(newEncrypted)));
        System.clearProperty(SYSPROP_ALGORITHM);
        System.clearProperty(SYSPROP_LEGACY);
        assertTrue(Arrays.equals(MESSAGE,
                encryptor("PBEWithMD5AndTripleDES", 1000).decrypt(newEncrypted)));
        // Without the legacy list, the legacy ciphertext cannot be decrypted
        System.setProperty(SYSPROP_ALGORITHM, "PBEWithMD5AndTripleDES");
        final StandardPBEByteEncryptor noLegacy = new StandardPBEByteEncryptor();
        noLegacy.setPassword(PASSWORD);
        assertDecryptionFails(noLegacy, legacyEncrypted);
    }


    public void testLegacyEntriesTriedInOrderWithTheirIterations() throws Exception {
        final byte[] legacy500 = legacyCiphertext("PBEWithMD5AndDES", 500);
        final byte[] legacyPrimaryIterations = legacyCiphertext("PBEWithSHA1AndDESede", 700);

        System.setProperty(SYSPROP_LEGACY,
                "NoSuchAlgorithmAtAll, PBEWithSHA1AndDESede, PBEWithMD5AndDES:500");

        final StandardPBEByteEncryptor rotated = new StandardPBEByteEncryptor();
        rotated.setPassword(PASSWORD);
        rotated.setAlgorithm("PBEWithMD5AndTripleDES");
        rotated.setKeyObtentionIterations(700);
        // An entry without iterations uses the primary iteration count (700);
        // the unavailable algorithm is skipped.
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacyPrimaryIterations)));
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacy500)));
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(rotated.encrypt(MESSAGE))));
    }


    public void testOriginalExceptionWhenAllAttemptsFail() throws Exception {
        final byte[] other = legacyCiphertext("PBEWithMD5AndDES", 999);

        System.setProperty(SYSPROP_LEGACY, "NoSuchAlgorithmAtAll,PBEWithSHA1AndDESede:5");
        final StandardPBEByteEncryptor rotated = new StandardPBEByteEncryptor();
        rotated.setPassword(PASSWORD);
        assertDecryptionFails(rotated, other);
        // Too short for every configuration
        assertDecryptionFails(rotated, new byte[] { 1, 2, 3 });
        // Still usable afterwards
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(rotated.encrypt(MESSAGE))));
    }


    public void testEmptyLegacyListBehavesAsBefore() throws Exception {
        final byte[] other = legacyCiphertext("PBEWithMD5AndDES", 999);
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setCryptoProvider(recorder);
        assertDecryptionFails(encryptor, other);
        assertDecryptionFails(encryptor, new byte[] { 1, 2, 3 });
        // No secondary configuration has been created
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    public void testLegacyEncryptorsAreLazyAndShareTheCryptoProvider() throws Exception {
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);

        System.setProperty(SYSPROP_LEGACY, "PBEWithMD5AndDES");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor rotated = new StandardPBEByteEncryptor();
        rotated.setPassword(PASSWORD);
        rotated.setAlgorithm("PBEWithMD5AndTripleDES");
        rotated.setProviderName("SunJCE");
        rotated.setCryptoProvider(recorder);
        rotated.initialize();
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));

        // Primary decryption works: no fallback, no secondary initialization
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(rotated.encrypt(MESSAGE))));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));

        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacyEncrypted)));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(4, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
        final RecordingCryptoProvider.Call lastCipherCall = 
            (RecordingCryptoProvider.Call) recorder.getCalls(RecordingCryptoProvider.GET_CIPHER).get(3);
        assertEquals("PBEWithMD5AndDES", lastCipherCall.getAlgorithm());
        assertTrue(lastCipherCall.toString().endsWith("ProviderRef[providerName=SunJCE])"));

        // Secondary initialized only once
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacyEncrypted)));
        assertEquals(4, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    public void testLegacyFallbackWithFixedSalt() throws Exception {
        final StandardPBEByteEncryptor old = encryptor("PBEWithMD5AndDES", 1000);
        old.setSaltGenerator(new StringFixedSaltGenerator(SALT));
        final byte[] legacyEncrypted = old.encrypt(MESSAGE);

        System.setProperty(SYSPROP_LEGACY, "PBEWithMD5AndDES");
        final StandardPBEByteEncryptor rotated = encryptor("PBEWithMD5AndTripleDES", 1000);
        rotated.setSaltGenerator(new StringFixedSaltGenerator(SALT));
        assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(legacyEncrypted)));
    }


    public void testClonesGetTheResolvedLegacyList() throws Exception {
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);

        System.setProperty(SYSPROP_LEGACY, "PBEWithMD5AndDES");
        final StandardPBEByteEncryptor rotated = encryptor("PBEWithMD5AndTripleDES", 1000);
        final StandardPBEByteEncryptor[] clones = rotated.cloneAndInitializeEncryptor(2);
        // The clone uses the list resolved by the original, not the policy
        System.clearProperty(SYSPROP_LEGACY);
        assertTrue(Arrays.equals(MESSAGE, clones[1].decrypt(legacyEncrypted)));
        assertTrue(Arrays.equals(MESSAGE, clones[0].decrypt(legacyEncrypted)));
    }


    public void testPooledEncryptorGetsFallback() throws Exception {
        final String legacyEncrypted = 
            new String(Base64.encodeBase64(legacyCiphertext("PBEWithMD5AndDES", 1000)), "US-ASCII");

        System.setProperty(SYSPROP_ALGORITHM, "PBEWithMD5AndTripleDES");
        System.setProperty(SYSPROP_LEGACY, "PBEWithMD5AndDES");
        final PooledPBEStringEncryptor pooled = new PooledPBEStringEncryptor();
        pooled.setPassword(PASSWORD);
        pooled.setPoolSize(3);
        for (int i = 0; i < 6; i++) {
            assertEquals(new String(MESSAGE, "UTF-8"), pooled.decrypt(legacyEncrypted));
        }
    }


    public void testProfileSpecificLegacyList() throws Exception {
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);

        System.setProperty(SYSPROP_STRONG_LEGACY, "PBEWithMD5AndDES");
        final StandardPBEByteEncryptor strong = new StandardPBEByteEncryptor();
        strong.setPassword(PASSWORD);
        strong.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        assertTrue(Arrays.equals(MESSAGE, strong.decrypt(legacyEncrypted)));

        // pbe.default has no legacy list
        final StandardPBEByteEncryptor tripleDes = encryptor("PBEWithMD5AndTripleDES", 1000);
        assertDecryptionFails(tripleDes, legacyEncrypted);
    }

}
