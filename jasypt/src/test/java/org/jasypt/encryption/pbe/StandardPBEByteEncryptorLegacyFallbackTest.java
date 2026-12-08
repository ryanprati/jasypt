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
import java.util.List;

import org.jasypt.commons.CommonUtils;
import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.golden.IncludedFixedSaltIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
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
public class StandardPBEByteEncryptorLegacyFallbackTest extends PBEEncryptorDelegationTestSupport {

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


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < SYSPROPS.length; i++) {
            setSystemProperty(SYSPROPS[i], null);
        }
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


    // ---------------------------------------------------------------------
    // Legacy entries with an IV generator component (rotation across IV
    // layouts)
    // ---------------------------------------------------------------------

    private static final byte[] SALT_AND_IV = "0123456789abcdef".getBytes();


    /*
     * Deterministic salt || IV || ciphertext of an AES encryptor, the layout
     * of a random-IV encryptor.
     */
    private static byte[] aesCiphertext(final int iterations) {
        final StandardPBEByteEncryptor encryptor = encryptor(AES_ALGORITHM, iterations);
        final IncludedFixedSaltIvGenerator generator = new IncludedFixedSaltIvGenerator(SALT_AND_IV);
        encryptor.setSaltGenerator(generator);
        encryptor.setIvGenerator(generator);
        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertEquals(16 + 16 + 32, encrypted.length);
        return encrypted;
    }


    private static StandardPBEByteEncryptor policyEncryptor() {
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        return encryptor;
    }


    /*
     * Rotation from the built-in PBEWithMD5AndDES (no IV) to AES with a
     * random IV: the legacy entry needs ":none", because inheriting the
     * primary's random IV generator makes it read an IV that is not there.
     */
    public void testLegacyEntryWithoutIvAfterRotationToRandomIv() throws Exception {
        // Produced before the rotation (which also changes the IV generator
        // of encryptors that only set an algorithm)
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);
        final byte[] shortMessage = new byte[] { 1, 2, 3 };
        final byte[] shortEncrypted = CommonUtils.appendArrays(SALT.getBytes(),
                encryptorWithSalt("PBEWithMD5AndDES", 1000).encrypt(shortMessage));
        assertEquals(8 + 8, shortEncrypted.length);

        final String[] working = {
            "PBEWithMD5AndDES::none", "PBEWithMD5AndDES:1000:none", " PBEWithMD5AndDES : : NONE "
        };
        for (int i = 0; i < working.length; i++) {
            setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM, "random", working[i]);
            final StandardPBEByteEncryptor rotated = policyEncryptor();
            assertTrue(working[i], Arrays.equals(MESSAGE, rotated.decrypt(legacyEncrypted)));
            // encrypt() uses AES with a random IV: 16-byte salt || 16-byte IV || ciphertext
            final byte[] newEncrypted = rotated.encrypt(MESSAGE);
            assertEquals(16 + 16 + 32, newEncrypted.length);
            assertFalse(Arrays.equals(newEncrypted, rotated.encrypt(MESSAGE)));
            assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(newEncrypted)));
            final StandardPBEByteEncryptor explicitAes = encryptor(AES_ALGORITHM, 1000);
            explicitAes.setIvGenerator(new RandomIvGenerator());
            assertTrue(Arrays.equals(MESSAGE, explicitAes.decrypt(newEncrypted)));
        }

        // Negative control: entries inheriting the primary's random IV
        // generator read the first ciphertext block as an IV. PBES1 ignores
        // that IV, so CBC decrypts the remaining blocks: the last one (and so
        // the padding) is right, the first one is garbage. The result is
        // silently corrupted data, not an exception.
        final String[] inheriting = {"PBEWithMD5AndDES", "PBEWithMD5AndDES:1000"};
        for (int i = 0; i < inheriting.length; i++) {
            setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM, "random", inheriting[i]);
            final byte[] corrupted = policyEncryptor().decrypt(legacyEncrypted);
            assertEquals(MESSAGE.length - 8, corrupted.length);
            assertFalse(Arrays.equals(MESSAGE, corrupted));
            // A message of a single block has nothing left after the "IV"
            assertDecryptionFails(policyEncryptor(), shortEncrypted);
        }
        // ... which the ":none" entry decrypts
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM, "random", "PBEWithMD5AndDES::none");
        assertTrue(Arrays.equals(shortMessage, policyEncryptor().decrypt(shortEncrypted)));
        // ... and a ":none" entry with the wrong iteration count
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM, "random", "PBEWithMD5AndDES:999:none");
        assertDecryptionFails(policyEncryptor(), legacyEncrypted);
    }


    private static StandardPBEByteEncryptor encryptorWithSalt(final String algorithm, final int iterations) {
        final StandardPBEByteEncryptor encryptor = encryptor(algorithm, iterations);
        encryptor.setSaltGenerator(new StringFixedSaltGenerator(SALT));
        return encryptor;
    }


    /*
     * The reverse: a primary without IV (the built-in pbe.default) and a
     * legacy AES entry with ":random" decrypts random-IV AES data.
     */
    public void testLegacyEntryWithRandomIvWhilePrimaryHasNone() throws Exception {
        final byte[] aesEncrypted = aesCiphertext(1000);

        final String[] working = {AES_ALGORITHM + "::random", AES_ALGORITHM + ":1000:random"};
        for (int i = 0; i < working.length; i++) {
            setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, working[i]);
            final StandardPBEByteEncryptor primary = policyEncryptor();
            assertTrue(working[i], Arrays.equals(MESSAGE, primary.decrypt(aesEncrypted)));
            // encrypt() still uses PBEWithMD5AndDES without IV: 8-byte salt || ciphertext
            final byte[] newEncrypted = primary.encrypt(MESSAGE);
            assertEquals(8 + 24, newEncrypted.length);
            assertTrue(Arrays.equals(MESSAGE, encryptor("PBEWithMD5AndDES", 1000).decrypt(newEncrypted)));
            assertTrue(Arrays.equals(MESSAGE, primary.decrypt(newEncrypted)));
        }

        // Negative control: the entry inheriting the primary's NoIvGenerator,
        // and a ":random" entry with the wrong iteration count
        final String[] failing = {AES_ALGORITHM, AES_ALGORITHM + ":500:random"};
        for (int i = 0; i < failing.length; i++) {
            setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, failing[i]);
            assertDecryptionFails(policyEncryptor(), aesEncrypted);
        }
    }


    /*
     * A ":random" entry gets a RandomIvGenerator created like the default
     * one: random.iv algorithm, and the crypto provider of the instance.
     */
    public void testLegacyRandomIvEntryUsesRandomIvProfileAndInstanceCryptoProvider() throws Exception {
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, AES_ALGORITHM + "::random");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = policyEncryptor();
        encryptor.setCryptoProvider(recorder);
        encryptor.initialize();
        // Default salt generator + IV generator of the legacy entry
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_SECURE_RANDOM,
                RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM);
        assertTrue(Arrays.equals(MESSAGE, encryptor.decrypt(aesCiphertext(1000))));
        final List<RecordingCryptoProvider.Call> ciphers =
            recorder.getCalls(RecordingCryptoProvider.GET_CIPHER);
        assertEquals(4, ciphers.size());
        assertEquals(AES_ALGORITHM, ciphers.get(3).getAlgorithm());

        // The random.iv profile drives the entry's generator: an unavailable
        // algorithm fails initialization, as for a primary ivGenerator=random
        setSystemProperty(CryptoPolicy.toSystemPropertyName(
                CryptoPolicy.PROFILE_RANDOM_IV, CryptoPolicy.KEY_SECURE_RANDOM_ALGORITHM), "NoSuchPRNGAtAll");
        try {
            policyEncryptor().initialize();
            fail("EncryptionInitializationException expected");
        } catch (final EncryptionInitializationException e) {
            // expected
        }
        // ... which entries without ":random" never consult
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null,
                AES_ALGORITHM + ", PBEWithMD5AndDES::none");
        policyEncryptor().initialize();
    }


    public void testClonesKeepTheLegacyEntryIvGenerator() throws Exception {
        final byte[] legacyEncrypted = legacyCiphertext("PBEWithMD5AndDES", 1000);

        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM, "random", "PBEWithMD5AndDES::none");
        final StandardPBEByteEncryptor rotated = policyEncryptor();
        final StandardPBEByteEncryptor[] clones = rotated.cloneAndInitializeEncryptor(3);
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, null);
        for (int i = 0; i < clones.length; i++) {
            assertTrue(Arrays.equals(MESSAGE, clones[i].decrypt(legacyEncrypted)));
            assertTrue(Arrays.equals(MESSAGE, clones[i].decrypt(clones[(i + 1) % clones.length].encrypt(MESSAGE))));
        }
    }

}
