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

import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import junit.framework.TestCase;

/**
 * <p>
 * Shared fixture for the tests of the random salt/IV generators routed
 * through the {@link CryptoProvider} SPI: saves and clears the policy
 * system property of the profile and the provider system property, and
 * resets {@link CryptoProviders} and {@link CryptoPolicy} around each test.
 * </p>
 *
 * @since 1.9.4
 */
public abstract class AbstractRandomGeneratorCryptoProviderTest extends TestCase {

    private String savedSysprop;
    private String savedProviderSysprop;


    /**
     * @return the policy profile of the generator under test.
     */
    protected abstract String getPolicyProfile();


    /**
     * @return the system property overriding the secure random algorithm of
     *         the profile under test.
     */
    protected String getSysprop() {
        return CryptoPolicy.toSystemPropertyName(
                getPolicyProfile(), CryptoPolicy.KEY_SECURE_RANDOM_ALGORITHM);
    }


    protected void setUp() throws Exception {
        super.setUp();
        this.savedSysprop = System.getProperty(getSysprop());
        this.savedProviderSysprop = System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        System.clearProperty(getSysprop());
        System.clearProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        restore(getSysprop(), this.savedSysprop);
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
    protected static String findAlternativeSecureRandomAlgorithm() {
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


    /**
     * @return the algorithms requested through getSecureRandom, in order.
     */
    protected static List<String> requestedAlgorithms(final RecordingCryptoProvider recording) {
        final List<String> result = new ArrayList<String>();
        final Iterator<RecordingCryptoProvider.Call> iter =
            recording.getCalls(RecordingCryptoProvider.GET_SECURE_RANDOM).iterator();
        while (iter.hasNext()) {
            result.add(iter.next().getAlgorithm());
        }
        return result;
    }

}
