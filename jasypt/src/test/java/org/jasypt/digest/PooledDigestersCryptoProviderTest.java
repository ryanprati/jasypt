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
package org.jasypt.digest;

import java.util.Arrays;

import org.jasypt.commons.CommonUtils;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.config.SimpleDigesterConfig;
import org.jasypt.digest.config.SimpleStringDigesterConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;


/**
 * Tests the {@link org.jasypt.crypto.CryptoProvider} routing, the profile
 * selection and the legacy matching fallback of {@link PooledByteDigester}
 * and {@link PooledStringDigester}: every digester of the pool must obtain
 * its <tt>MessageDigest</tt> from the resolved crypto provider and use the
 * resolved profile.
 */
public class PooledDigestersCryptoProviderTest extends DigesterPolicyTestSupport {

    private static final int POOL_SIZE = 3;

    private static final String MESSAGE_STRING = "This is a test message";
    private static final String WRONG_MESSAGE_STRING = "This is another message";

    private static final String SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_OUTPUT_TYPE);


    protected void setUp() throws Exception {
        super.setUp();
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, null);
    }


    private static PooledByteDigester pooledByte() {
        final PooledByteDigester digester = new PooledByteDigester();
        digester.setPoolSize(POOL_SIZE);
        return digester;
    }

    private static PooledStringDigester pooledString() {
        final PooledStringDigester digester = new PooledStringDigester();
        digester.setPoolSize(POOL_SIZE);
        return digester;
    }


    /*
     * Uses every digester of the pool (round robin) once for digest() and
     * once for matches().
     */
    private static void useEveryMember(final PooledByteDigester digester) {
        for (int i = 0; i < POOL_SIZE; i++) {
            final byte[] digest = digester.digest(MESSAGE);
            assertTrue(digester.matches(MESSAGE, digest));
        }
    }

    private static void useEveryMember(final PooledStringDigester digester) {
        for (int i = 0; i < POOL_SIZE; i++) {
            final String digest = digester.digest(MESSAGE_STRING);
            assertTrue(digester.matches(MESSAGE_STRING, digest));
        }
    }


    /*
     * Every pool member requested exactly one MessageDigest with the
     * specified algorithm from the recorder.
     */
    private static void assertEveryMemberRouted(final RecordingCryptoProvider recorder,
            final String algorithm) {
        assertEquals(POOL_SIZE, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                algorithm, "ProviderRef[default]");
    }



    public void testInstanceCryptoProviderServesEveryPoolMember() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider byteRecorder = new RecordingCryptoProvider();
        final PooledByteDigester byteDigester = pooledByte();
        byteDigester.setCryptoProvider(byteRecorder);
        useEveryMember(byteDigester);
        assertEveryMemberRouted(byteRecorder, StandardByteDigester.DEFAULT_ALGORITHM);
        // The default salt generator is created (with the instance crypto
        // provider) once, by the first digester, and shared by the clones
        assertEquals(1, byteRecorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        final RecordingCryptoProvider stringRecorder = new RecordingCryptoProvider();
        final PooledStringDigester stringDigester = pooledString();
        stringDigester.setAlgorithm("SHA-1");
        stringDigester.setCryptoProvider(stringRecorder);
        useEveryMember(stringDigester);
        assertEveryMemberRouted(stringRecorder, "SHA-1");
        assertEquals(1, stringRecorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        assertEquals(0, globalRecorder.getCalls().size());
    }


    public void testNullCryptoProviderRemovesExplicitSetting() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();

        final PooledByteDigester byteDigester = pooledByte();
        byteDigester.setCryptoProvider(recorder);
        byteDigester.setCryptoProvider(null);
        useEveryMember(byteDigester);

        final PooledStringDigester stringDigester = pooledString();
        stringDigester.setCryptoProvider(recorder);
        stringDigester.setCryptoProvider(null);
        useEveryMember(stringDigester);

        assertEquals(0, recorder.getCalls().size());
        assertEquals(2 * POOL_SIZE, globalRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testConfigCryptoProviderServesEveryPoolMember() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider byteRecorder = new RecordingCryptoProvider();
        final SimpleDigesterConfig byteConfig = new SimpleDigesterConfig();
        byteConfig.setCryptoProvider(byteRecorder);
        final PooledByteDigester byteDigester = pooledByte();
        byteDigester.setConfig(byteConfig);
        useEveryMember(byteDigester);
        assertEveryMemberRouted(byteRecorder, StandardByteDigester.DEFAULT_ALGORITHM);

        final RecordingCryptoProvider stringRecorder = new RecordingCryptoProvider();
        final SimpleStringDigesterConfig stringConfig = new SimpleStringDigesterConfig();
        stringConfig.setAlgorithm("SHA-256");
        stringConfig.setCryptoProvider(stringRecorder);
        final PooledStringDigester stringDigester = pooledString();
        stringDigester.setConfig(stringConfig);
        useEveryMember(stringDigester);
        assertEveryMemberRouted(stringRecorder, "SHA-256");

        assertEquals(0, globalRecorder.getCalls().size());

        // The setter wins over the config for every member
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final PooledStringDigester overridden = pooledString();
        overridden.setConfig(stringConfig);
        overridden.setCryptoProvider(setterRecorder);
        useEveryMember(overridden);
        assertEveryMemberRouted(setterRecorder, "SHA-256");
        assertEquals(POOL_SIZE, stringRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testGlobalDefaultCryptoProviderServesEveryPoolMember() throws Exception {
        final RecordingCryptoProvider byteRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(byteRecorder);
        useEveryMember(pooledByte());
        assertEveryMemberRouted(byteRecorder, StandardByteDigester.DEFAULT_ALGORITHM);

        final RecordingCryptoProvider stringRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(stringRecorder);
        useEveryMember(pooledString());
        assertEveryMemberRouted(stringRecorder, StandardByteDigester.DEFAULT_ALGORITHM);
    }


    public void testSetProfileAppliesToEveryPoolMember() throws Exception {
        final byte[] expected = explicitDigester("SHA-256", 100000, 16).digest(MESSAGE);

        final RecordingCryptoProvider byteRecorder = new RecordingCryptoProvider();
        final PooledByteDigester byteDigester = pooledByte();
        byteDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        byteDigester.setSaltGenerator(new SequenceSaltGenerator());
        byteDigester.setCryptoProvider(byteRecorder);
        for (int i = 0; i < POOL_SIZE; i++) {
            assertTrue(Arrays.equals(expected, byteDigester.digest(MESSAGE)));
        }
        assertEveryMemberRouted(byteRecorder, "SHA-256");

        // String pool: the profile's output type also applies to every member
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, "hexadecimal");
        final StandardStringDigester explicitString = new StandardStringDigester();
        explicitString.setAlgorithm("SHA-256");
        explicitString.setIterations(100000);
        explicitString.setSaltSizeBytes(16);
        explicitString.setSaltGenerator(new SequenceSaltGenerator());
        explicitString.setStringOutputType("hexadecimal");
        final String expectedString = explicitString.digest(MESSAGE_STRING);
        assertEquals(CommonUtils.toHexadecimal(
                explicitDigester("SHA-256", 100000, 16).digest(
                        MESSAGE_STRING.getBytes(StandardStringDigester.MESSAGE_CHARSET))),
                expectedString);

        final RecordingCryptoProvider stringRecorder = new RecordingCryptoProvider();
        final PooledStringDigester stringDigester = pooledString();
        stringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        stringDigester.setSaltGenerator(new SequenceSaltGenerator());
        stringDigester.setCryptoProvider(stringRecorder);
        stringDigester.initialize();
        // Policy changes after the pool was initialized do not affect any member
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, "base64");
        for (int i = 0; i < POOL_SIZE; i++) {
            assertEquals(expectedString, stringDigester.digest(MESSAGE_STRING));
        }
        assertEveryMemberRouted(stringRecorder, "SHA-256");
    }


    public void testSetProfileValidation() throws Exception {
        final PooledByteDigester byteDigester = pooledByte();
        final PooledStringDigester stringDigester = pooledString();
        final String[] invalid = {
            null, "", "digest.nonexisting", CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.PROFILE_RANDOM_SALT
        };
        for (int i = 0; i < invalid.length; i++) {
            try {
                byteDigester.setProfile(invalid[i]);
                fail(invalid[i]);
            } catch (final IllegalArgumentException e) {
                // expected
            }
            try {
                stringDigester.setProfile(invalid[i]);
                fail(invalid[i]);
            } catch (final IllegalArgumentException e) {
                // expected
            }
        }
        byteDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC);
        stringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC);
    }


    public void testLegacyFallbackThroughPool() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);
        final String oldStringDigest = new StandardStringDigester().digest(MESSAGE_STRING);

        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, "MD5");

        final RecordingCryptoProvider byteRecorder = new RecordingCryptoProvider();
        final PooledByteDigester byteDigester = pooledByte();
        byteDigester.setCryptoProvider(byteRecorder);
        byteDigester.initialize();
        // Policy changes after the pool was initialized do not affect any
        // member: every clone got the resolved legacy list
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, null);
        for (int i = 0; i < POOL_SIZE; i++) {
            assertTrue(byteDigester.matches(MESSAGE, oldDigest));
        }
        // One primary (SHA-256) and one lazily-created legacy (MD5)
        // MessageDigest per member, all through the pool's crypto provider
        assertEquals(2 * POOL_SIZE, byteRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        for (int i = 0; i < POOL_SIZE; i++) {
            // digest() uses the primary SHA-256 configuration (8 + 32 bytes)
            assertEquals(40, byteDigester.digest(MESSAGE).length);
            try {
                byteDigester.matches("This is another message".getBytes(), oldDigest);
                fail();
            } catch (final EncryptionOperationNotPossibleException e) {
                // expected: the primary's failure
            }
        }

        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, "MD5");
        final PooledStringDigester stringDigester = pooledString();
        for (int i = 0; i < POOL_SIZE; i++) {
            assertTrue(stringDigester.matches(MESSAGE_STRING, oldStringDigest));
            final String newDigest = stringDigester.digest(MESSAGE_STRING);
            assertTrue(stringDigester.matches(MESSAGE_STRING, newDigest));
            assertFalse(stringDigester.matches(WRONG_MESSAGE_STRING, newDigest));
        }
    }


    public void testSettersAfterInitializationFail() throws Exception {
        // Pool size 1 included: there the first digester itself is not
        // initialized until it is used, but the pool is.
        final int[] poolSizes = {1, POOL_SIZE};
        for (int i = 0; i < poolSizes.length; i++) {
            final PooledByteDigester byteDigester = new PooledByteDigester();
            byteDigester.setPoolSize(poolSizes[i]);
            byteDigester.initialize();
            assertSettersFail(byteDigester, null);

            final PooledStringDigester stringDigester = new PooledStringDigester();
            stringDigester.setPoolSize(poolSizes[i]);
            stringDigester.initialize();
            assertSettersFail(null, stringDigester);
        }
    }


    private static void assertSettersFail(final PooledByteDigester byteDigester,
            final PooledStringDigester stringDigester) {
        final CryptoProvider provider = new RecordingCryptoProvider();
        try {
            if (byteDigester != null) {
                byteDigester.setCryptoProvider(provider);
            } else {
                stringDigester.setCryptoProvider(provider);
            }
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
        try {
            if (byteDigester != null) {
                byteDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
            } else {
                stringDigester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
            }
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
    }

}
