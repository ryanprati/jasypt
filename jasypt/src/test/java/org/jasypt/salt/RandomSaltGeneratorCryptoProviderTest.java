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
package org.jasypt.salt;

import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.jasypt.crypto.AbstractRandomGeneratorCryptoProviderTest;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.FailingCryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.exceptions.EncryptionInitializationException;

/**
 * <p>
 * Tests that {@link RandomSaltGenerator} obtains its algorithm from
 * {@link CryptoPolicy} (profile <tt>random.salt</tt>) and its
 * <tt>SecureRandom</tt> from the {@link org.jasypt.crypto.CryptoProvider} SPI.
 * </p>
 *
 * @since 1.9.4
 */
public class RandomSaltGeneratorCryptoProviderTest extends AbstractRandomGeneratorCryptoProviderTest {

    protected String getPolicyProfile() {
        return CryptoPolicy.PROFILE_RANDOM_SALT;
    }


    public void testConstantUnchanged() throws Exception {
        assertEquals("SHA1PRNG", RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM);
        assertEquals(RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                CryptoPolicy.getBuiltInProfile(CryptoPolicy.PROFILE_RANDOM_SALT)
                        .getSecureRandomAlgorithm());
    }


    public void testNoArgConstructorRequestsPolicyDefault() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        new RandomSaltGenerator();
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(recording));
    }


    public void testExplicitConstructorRequestsExplicitAlgorithm() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        final String algorithm = (alternative == null ? "SHA1PRNG" : alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        new RandomSaltGenerator(algorithm);
        assertEquals(Collections.singletonList(algorithm), requestedAlgorithms(recording));
    }


    public void testSetCryptoProviderRoutesThroughGivenProvider() throws Exception {
        final RecordingCryptoProvider defaultRecording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(defaultRecording);
        final RandomSaltGenerator generator = new RandomSaltGenerator();
        assertEquals(1, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        final RecordingCryptoProvider other = new RecordingCryptoProvider();
        generator.setCryptoProvider(other);
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(other));
        assertEquals(1, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(16, generator.generateSalt(16).length);

        // null reverts to the default provider
        generator.setCryptoProvider(null);
        assertEquals(2, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(1, other.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(8, generator.generateSalt(8).length);
    }


    public void testSetCryptoProviderKeepsAlgorithmResolvedAtConstruction() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        if (alternative == null) {
            System.out.println("Skipping " + getName() + ": no SecureRandom algorithm other than SHA1PRNG");
            return;
        }
        final RandomSaltGenerator generator = new RandomSaltGenerator(alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        generator.setCryptoProvider(recording);
        assertEquals(Collections.singletonList(alternative), requestedAlgorithms(recording));
    }


    public void testPolicyOverrideBySystemProperty() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        if (alternative == null) {
            System.out.println("Skipping " + getName() + ": no SecureRandom algorithm other than SHA1PRNG");
            return;
        }
        System.setProperty(getSysprop(), alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);

        new RandomSaltGenerator();
        assertEquals(Collections.singletonList(alternative), requestedAlgorithms(recording));

        // Explicit argument still wins over the policy
        recording.clear();
        new RandomSaltGenerator("SHA1PRNG");
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(recording));
    }


    public void testPolicyOverrideWithUnknownAlgorithmFails() throws Exception {
        System.setProperty(getSysprop(), "NoSuchSecureRandomAlgorithm");
        try {
            new RandomSaltGenerator();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
    }


    public void testUnknownAlgorithm() throws Exception {
        try {
            new RandomSaltGenerator("NoSuchSecureRandomAlgorithm");
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
        final RandomSaltGenerator generator = new RandomSaltGenerator();
        try {
            generator.setCryptoProvider(new RecordingCryptoProvider() {
                public java.security.SecureRandom getSecureRandom(final String algorithm)
                        throws NoSuchAlgorithmException {
                    throw new NoSuchAlgorithmException(algorithm);
                }
            });
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
        // The previous SecureRandom is kept
        assertEquals(4, generator.generateSalt(4).length);
    }


    public void testSaltGeneration() throws Exception {
        final RandomSaltGenerator generator = new RandomSaltGenerator();
        assertTrue(generator.includePlainSaltInEncryptionResults());
        assertEquals(0, generator.generateSalt(0).length);
        assertEquals(8, generator.generateSalt(8).length);
        assertEquals(16, generator.generateSalt(16).length);
        assertFalse(java.util.Arrays.equals(generator.generateSalt(16), generator.generateSalt(16)));
    }


    public void testConcurrentGenerationWhileChangingProvider() throws Exception {
        final RandomSaltGenerator generator = new RandomSaltGenerator();
        final List<Throwable> errors = Collections.synchronizedList(new ArrayList<Throwable>());
        final Thread[] threads = new Thread[4];
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread() {
                public void run() {
                    try {
                        for (int j = 0; j < 500; j++) {
                            if (generator.generateSalt(8).length != 8) {
                                throw new AssertionError("bad salt length");
                            }
                        }
                    } catch (Throwable t) {
                        errors.add(t);
                    }
                }
            };
            threads[i].start();
        }
        for (int i = 0; i < 50; i++) {
            generator.setCryptoProvider(i % 2 == 0 ? new RecordingCryptoProvider() : null);
        }
        for (int i = 0; i < threads.length; i++) {
            threads[i].join();
        }
        assertTrue(errors.toString(), errors.isEmpty());
    }


    public void testStandardPBEStringEncryptorRoutesSaltThroughProvider() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        final StandardPBEStringEncryptor encryptor = new StandardPBEStringEncryptor();
        encryptor.setPassword("secret");
        final String encrypted = encryptor.encrypt("hello");
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(recording));
        assertEquals("hello", encryptor.decrypt(encrypted));
    }


    public void testConstructorWithProviderUsesOnlyGivenProvider() throws Exception {
        final RecordingCryptoProvider forbiddenDefault =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        CryptoProviders.setDefault(forbiddenDefault);
        final RecordingCryptoProvider given = new RecordingCryptoProvider();
        assertEquals(16, new RandomSaltGenerator("SHA1PRNG", given).generateSalt(16).length);
        assertEquals(1, given.getCalls().size());
        assertEquals("getSecureRandom(SHA1PRNG, null)", given.getCalls().get(0).toString());
        assertEquals(0, forbiddenDefault.getCalls().size());
    }


    public void testConstructorWithNullProviderUsesDefault() throws Exception {
        final RecordingCryptoProvider defaultRecording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(defaultRecording);
        assertEquals(16, new RandomSaltGenerator("SHA1PRNG", null).generateSalt(16).length);
        assertEquals(1, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
    }


    public void testConstructorWithUnavailableAlgorithmFails() throws Exception {
        try {
            new RandomSaltGenerator("SHA1PRNG", new FailingCryptoProvider(new String[] {
                    RecordingCryptoProvider.GET_SECURE_RANDOM })).generateSalt(16);
            fail("EncryptionInitializationException expected");
        } catch (final EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
    }

}
