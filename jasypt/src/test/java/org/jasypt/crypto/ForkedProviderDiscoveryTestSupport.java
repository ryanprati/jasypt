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

import java.lang.management.ManagementFactory;
import java.net.URL;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;

import junit.framework.TestCase;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.salt.RandomSaltGenerator;

/**
 * <p>
 * Shared fixture of the end-to-end provider discovery tests that run in a
 * separate, freshly started test JVM (a dedicated surefire execution, see
 * <tt>jasypt/pom.xml</tt>) with a Bouncy Castle-backed provider. Nothing
 * here calls {@link CryptoProviders#setDefault(CryptoProvider)} or
 * {@link CryptoProviders#reset()}: the provider must be resolved by the
 * discovery path under test, exactly as in a real deployment.
 * </p>
 * <p>
 * Subclasses are named <tt>*ForkedIT</tt>, which the default surefire
 * includes do not match, so they never run in the default test JVM. If one
 * is run without its fork configuration anyway, {@link #setUp()} FAILS
 * (it never skips silently).
 * </p>
 *
 * @since 1.9.4
 */
public abstract class ForkedProviderDiscoveryTestSupport extends TestCase {

    /** Classpath resource read by <tt>ServiceLoader</tt>. */
    protected static final String SERVICES_RESOURCE =
        "META-INF/services/" + CryptoProvider.class.getName();

    /** Name of the Bouncy Castle JCA provider ("BC"). */
    protected static final String BC = new BouncyCastleProvider().getName();

    private static final String PBE_ALGORITHM = "PBEWithMD5AndDES";
    private static final String DIGEST_ALGORITHM = "SHA-256";
    private static final String PASSWORD = "forked-discovery-password";
    private static final String MESSAGE = "Forked JVM provider discovery";


    /**
     * @return the Bouncy Castle-backed provider class the discovery path
     *         under test must resolve.
     */
    protected abstract Class<? extends RecordingCryptoProvider> getExpectedProviderClass();

    /**
     * Fails unless this JVM was started with the configuration of the
     * discovery path under test (and nothing that would let another path
     * serve the provider).
     */
    protected abstract void assertDiscoveryConfiguration();


    protected void setUp() throws Exception {
        super.setUp();
        assertDiscoveryConfiguration();
    }


    /**
     * @return the default provider, asserting it is the expected
     *         Bouncy Castle-backed class, with its recorded calls cleared.
     */
    protected RecordingCryptoProvider discovered() {
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertNotNull(provider);
        assertEquals(getExpectedProviderClass(), provider.getClass());
        final RecordingCryptoProvider recording = (RecordingCryptoProvider) provider;
        recording.clear();
        return recording;
    }


    protected static URL getServicesResource() {
        final ClassLoader context = Thread.currentThread().getContextClassLoader();
        final ClassLoader loader =
            (context != null ? context : ForkedProviderDiscoveryTestSupport.class.getClassLoader());
        return loader.getResource(SERVICES_RESOURCE);
    }


    private static void assertAllServedBy(final List<RecordingCryptoProvider.Call> calls, 
            final String providerName) {
        assertFalse("no calls recorded", calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(call.toString(), providerName, call.getServedBy());
        }
    }


    private static void assertNoneServedBy(final List<RecordingCryptoProvider.Call> calls, 
            final String providerName) {
        assertFalse("no calls recorded", calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertNotNull(call.toString(), call.getServedBy());
            assertFalse(call.toString(), providerName.equals(call.getServedBy()));
        }
    }



    public void testDefaultProviderIsResolvedByDiscovery() throws Exception {
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertEquals(getExpectedProviderClass(), provider.getClass());
        // Resolved only once
        assertSame(provider, CryptoProviders.getDefault());
        // Evidence in the build log that this ran in its own JVM
        System.out.println(
                "[forked-provider-discovery] " + getClass().getName() +
                " JVM=" + ManagementFactory.getRuntimeMXBean().getName() +
                " default provider=" + provider.getClass().getName() +
                " " + CryptoProviders.SYSTEM_PROPERTY_PROVIDER + "=" + 
                System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER) +
                " services=" + getServicesResource());
    }


    public void testPBEStringEncryptorRoutesThroughBouncyCastleAndInteroperates() throws Exception {
        final RecordingCryptoProvider discovered = discovered();

        // No setCryptoProvider: uses the discovered default provider
        final StandardPBEStringEncryptor bcEncryptor = new StandardPBEStringEncryptor();
        bcEncryptor.setAlgorithm(PBE_ALGORITHM);
        bcEncryptor.setPassword(PASSWORD);
        final String bcEncrypted = bcEncryptor.encrypt(MESSAGE);
        assertFalse(MESSAGE.equals(bcEncrypted));

        assertAllServedBy(discovered.getCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY), BC);
        assertAllServedBy(discovered.getCalls(RecordingCryptoProvider.GET_CIPHER), BC);
        // The default salt generator is created with the resolved provider
        assertTrue(discovered.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM) > 0);

        final RecordingCryptoProvider jca = new RecordingCryptoProvider(new JcaCryptoProvider());
        final StandardPBEStringEncryptor jcaEncryptor = new StandardPBEStringEncryptor();
        jcaEncryptor.setCryptoProvider(jca);
        jcaEncryptor.setAlgorithm(PBE_ALGORITHM);
        jcaEncryptor.setPassword(PASSWORD);

        discovered.clear();
        // Bouncy Castle -> JCA
        assertEquals(MESSAGE, jcaEncryptor.decrypt(bcEncrypted));
        // JCA -> Bouncy Castle
        final String jcaEncrypted = jcaEncryptor.encrypt(MESSAGE);
        assertFalse(MESSAGE.equals(jcaEncrypted));
        assertEquals(MESSAGE, bcEncryptor.decrypt(jcaEncrypted));

        // The JCA side never touched Bouncy Castle nor the default provider
        assertNoneServedBy(jca.getCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY), BC);
        assertNoneServedBy(jca.getCalls(RecordingCryptoProvider.GET_CIPHER), BC);
        assertEquals(0, discovered.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(0, discovered.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    public void testStringDigesterRoutesThroughBouncyCastleAndInteroperates() throws Exception {
        final RecordingCryptoProvider discovered = discovered();

        final StandardStringDigester bcDigester = new StandardStringDigester();
        bcDigester.setAlgorithm(DIGEST_ALGORITHM);
        final String bcDigest = bcDigester.digest(MESSAGE);
        assertAllServedBy(discovered.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST), BC);

        final RecordingCryptoProvider jca = new RecordingCryptoProvider(new JcaCryptoProvider());
        final StandardStringDigester jcaDigester = new StandardStringDigester();
        jcaDigester.setCryptoProvider(jca);
        jcaDigester.setAlgorithm(DIGEST_ALGORITHM);
        final String jcaDigest = jcaDigester.digest(MESSAGE);
        assertNoneServedBy(jca.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST), BC);

        // Salted digests verify across providers
        assertTrue(jcaDigester.matches(MESSAGE, bcDigest));
        assertTrue(bcDigester.matches(MESSAGE, jcaDigest));
        assertFalse(jcaDigester.matches(MESSAGE + "x", bcDigest));

        // Unsalted digests are identical
        final StandardStringDigester bcUnsalted = new StandardStringDigester();
        bcUnsalted.setAlgorithm(DIGEST_ALGORITHM);
        bcUnsalted.setSaltSizeBytes(0);
        final StandardStringDigester jcaUnsalted = new StandardStringDigester();
        jcaUnsalted.setCryptoProvider(new JcaCryptoProvider());
        jcaUnsalted.setAlgorithm(DIGEST_ALGORITHM);
        jcaUnsalted.setSaltSizeBytes(0);
        discovered.clear();
        assertEquals(jcaUnsalted.digest(MESSAGE), bcUnsalted.digest(MESSAGE));
        assertAllServedBy(discovered.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST), BC);
    }


    public void testRandomSaltGeneratorRoutesThroughDiscoveredProvider() throws Exception {
        final RecordingCryptoProvider discovered = discovered();

        final RandomSaltGenerator generator = new RandomSaltGenerator();
        final List<RecordingCryptoProvider.Call> calls =
            discovered.getCalls(RecordingCryptoProvider.GET_SECURE_RANDOM);
        assertEquals(1, calls.size());
        final RecordingCryptoProvider.Call call = calls.get(0);

        /*
         * Bouncy Castle 1.40 registers no JCA SecureRandom service, so the
         * Bouncy Castle-backed provider serves SecureRandom through
         * JcaCryptoProvider (see BouncyCastleCryptoProvider): the request
         * must still go through the discovered provider.
         */
        assertNull(new BouncyCastleProvider().getService("SecureRandom", call.getAlgorithm()));
        assertEquals(
                new JcaCryptoProvider().getSecureRandom(call.getAlgorithm()).getProvider().getName(),
                call.getServedBy());

        final byte[] salt1 = generator.generateSalt(16);
        final byte[] salt2 = generator.generateSalt(16);
        assertEquals(16, salt1.length);
        assertEquals(16, salt2.length);
        assertFalse(Arrays.equals(salt1, salt2));
        // The SecureRandom is obtained once, not per salt
        assertEquals(1, discovered.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
    }

}
