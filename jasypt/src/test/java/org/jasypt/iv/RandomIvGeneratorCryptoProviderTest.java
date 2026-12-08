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
package org.jasypt.iv;

import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.util.text.AES256TextEncryptor;

/**
 * <p>
 * Tests that {@link RandomIvGenerator} obtains its algorithm from
 * {@link CryptoPolicy} (profile <tt>random.iv</tt>) and its
 * <tt>SecureRandom</tt> from the {@link org.jasypt.crypto.CryptoProvider} SPI.
 * </p>
 *
 * @since 1.9.4
 */
public class RandomIvGeneratorCryptoProviderTest extends TestCase {

    private static final String SYSPROP =
        CryptoPolicy.toSystemPropertyName(
                CryptoPolicy.PROFILE_RANDOM_IV, CryptoPolicy.KEY_SECURE_RANDOM_ALGORITHM);

    private String savedSysprop;
    private String savedProviderSysprop;


    protected void setUp() throws Exception {
        super.setUp();
        this.savedSysprop = System.getProperty(SYSPROP);
        this.savedProviderSysprop = System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        System.clearProperty(SYSPROP);
        System.clearProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        restore(SYSPROP, this.savedSysprop);
        restore(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, this.savedProviderSysprop);
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    private static void restore(final String name, final String value) {
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
    }


    /**
     * @return a SecureRandom algorithm other than SHA1PRNG available in this
     *         JVM (NativePRNG preferred), or null if there is none.
     */
    static String findAlternativeSecureRandomAlgorithm() {
        final Set<String> algos = Security.getAlgorithms("SecureRandom");
        if (algos.contains("NATIVEPRNG")) {
            return "NativePRNG";
        }
        final List<String> sorted = new ArrayList<String>(algos);
        Collections.sort(sorted);
        final Iterator<String> iter = sorted.iterator();
        while (iter.hasNext()) {
            final String algo = iter.next();
            if (!"SHA1PRNG".equalsIgnoreCase(algo)) {
                return algo;
            }
        }
        return null;
    }


    private static List<String> requestedAlgorithms(final RecordingCryptoProvider recording) {
        final List<String> result = new ArrayList<String>();
        final Iterator<RecordingCryptoProvider.Call> iter =
            recording.getCalls(RecordingCryptoProvider.GET_SECURE_RANDOM).iterator();
        while (iter.hasNext()) {
            result.add(iter.next().getAlgorithm());
        }
        return result;
    }


    public void testConstantUnchanged() throws Exception {
        assertEquals("SHA1PRNG", RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM);
        assertEquals(RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                CryptoPolicy.getBuiltInProfile(CryptoPolicy.PROFILE_RANDOM_IV)
                        .getSecureRandomAlgorithm());
    }


    public void testNoArgConstructorRequestsPolicyDefault() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        new RandomIvGenerator();
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(recording));
    }


    public void testExplicitConstructorRequestsExplicitAlgorithm() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        final String algorithm = (alternative == null ? "SHA1PRNG" : alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        new RandomIvGenerator(algorithm);
        assertEquals(Collections.singletonList(algorithm), requestedAlgorithms(recording));
    }


    public void testSetCryptoProviderRoutesThroughGivenProvider() throws Exception {
        final RecordingCryptoProvider defaultRecording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(defaultRecording);
        final RandomIvGenerator generator = new RandomIvGenerator();
        assertEquals(1, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        final RecordingCryptoProvider other = new RecordingCryptoProvider();
        generator.setCryptoProvider(other);
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(other));
        assertEquals(1, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(16, generator.generateIv(16).length);

        // null reverts to the default provider
        generator.setCryptoProvider(null);
        assertEquals(2, defaultRecording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(1, other.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(8, generator.generateIv(8).length);
    }


    public void testSetCryptoProviderKeepsAlgorithmResolvedAtConstruction() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        if (alternative == null) {
            System.out.println("Skipping " + getName() + ": no SecureRandom algorithm other than SHA1PRNG");
            return;
        }
        final RandomIvGenerator generator = new RandomIvGenerator(alternative);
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
        System.setProperty(SYSPROP, alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);

        new RandomIvGenerator();
        assertEquals(Collections.singletonList(alternative), requestedAlgorithms(recording));

        // Explicit argument still wins over the policy
        recording.clear();
        new RandomIvGenerator("SHA1PRNG");
        assertEquals(Collections.singletonList("SHA1PRNG"), requestedAlgorithms(recording));
    }


    public void testPolicyOverrideWithUnknownAlgorithmFails() throws Exception {
        System.setProperty(SYSPROP, "NoSuchSecureRandomAlgorithm");
        try {
            new RandomIvGenerator();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
    }


    public void testUnknownAlgorithm() throws Exception {
        try {
            new RandomIvGenerator("NoSuchSecureRandomAlgorithm");
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
        }
        final RandomIvGenerator generator = new RandomIvGenerator();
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
        assertEquals(4, generator.generateIv(4).length);
    }


    public void testIvGeneration() throws Exception {
        final RandomIvGenerator generator = new RandomIvGenerator();
        assertTrue(generator.includePlainIvInEncryptionResults());
        assertEquals(0, generator.generateIv(0).length);
        assertEquals(8, generator.generateIv(8).length);
        assertEquals(16, generator.generateIv(16).length);
        assertFalse(java.util.Arrays.equals(generator.generateIv(16), generator.generateIv(16)));
    }


    public void testConcurrentGenerationWhileChangingProvider() throws Exception {
        final RandomIvGenerator generator = new RandomIvGenerator();
        final List<Throwable> errors = Collections.synchronizedList(new ArrayList<Throwable>());
        final Thread[] threads = new Thread[4];
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread() {
                public void run() {
                    try {
                        for (int j = 0; j < 500; j++) {
                            if (generator.generateIv(8).length != 8) {
                                throw new AssertionError("bad IV length");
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


    public void testAES256TextEncryptorRoutesIvThroughProvider() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        final AES256TextEncryptor encryptor = new AES256TextEncryptor();
        encryptor.setPassword("secret");
        final String encrypted = encryptor.encrypt("hello");
        // One request for the IV generator (RandomIvGenerator) and one for
        // the salt generator (RandomSaltGenerator), both SHA1PRNG by default
        assertEquals(2, recording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(java.util.Arrays.asList(new String[] {"SHA1PRNG", "SHA1PRNG"}),
                requestedAlgorithms(recording));
        assertEquals("hello", encryptor.decrypt(encrypted));
    }


    public void testAES256TextEncryptorUsesIvPolicy() throws Exception {
        final String alternative = findAlternativeSecureRandomAlgorithm();
        if (alternative == null) {
            System.out.println("Skipping " + getName() + ": no SecureRandom algorithm other than SHA1PRNG");
            return;
        }
        System.setProperty(SYSPROP, alternative);
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        final AES256TextEncryptor encryptor = new AES256TextEncryptor();
        encryptor.setPassword("secret");
        final String encrypted = encryptor.encrypt("hello");
        // The IV generator follows random.iv; the salt generator still uses
        // the random.salt built-in default
        assertTrue(requestedAlgorithms(recording).contains(alternative));
        assertTrue(requestedAlgorithms(recording).contains("SHA1PRNG"));
        assertEquals("hello", encryptor.decrypt(encrypted));
    }

}
