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

import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.salt.SaltGenerator;


/**
 * Shared fixture for the tests of the crypto provider routing, the profile
 * defaults and the legacy matching fallback of the digesters. Global crypto
 * state is reset before and after every test, the <tt>digest.default</tt>
 * policy system properties and <tt>jasypt.crypto.provider</tt> are cleared
 * before every test, and every system property changed with
 * {@link #setSystemProperty(String, String)} is restored.
 */
public abstract class DigesterPolicyTestSupport extends TestCase {

    protected static final byte[] MESSAGE = "This is a test message".getBytes();

    protected static final String SYSPROP_DIGEST_DEFAULT_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_ALGORITHM);
    protected static final String SYSPROP_DIGEST_DEFAULT_ITERATIONS =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_ITERATIONS);
    protected static final String SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_SALT_SIZE_BYTES);
    protected static final String SYSPROP_DIGEST_DEFAULT_LEGACY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_LEGACY);

    private static final String[] CLEARED_SYSPROPS = {
        SYSPROP_DIGEST_DEFAULT_ALGORITHM,
        SYSPROP_DIGEST_DEFAULT_ITERATIONS,
        SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES,
        SYSPROP_DIGEST_DEFAULT_LEGACY,
        CryptoPolicy.SYSTEM_PROPERTY_CONFIG,
        CryptoProviders.SYSTEM_PROPERTY_PROVIDER
    };

    private final Map<String,String> savedSystemProperties = new HashMap<String,String>();


    /**
     * Deterministic salt generator (salt byte i = i + 1) that includes the
     * plain salt in the digest, so that the length of a digest reveals the
     * salt size used and digests of identically-configured digesters are
     * byte-for-byte equal.
     */
    protected static final class SequenceSaltGenerator implements SaltGenerator {

        public byte[] generateSalt(final int lengthBytes) {
            final byte[] salt = new byte[lengthBytes];
            for (int i = 0; i < lengthBytes; i++) {
                salt[i] = (byte) (i + 1);
            }
            return salt;
        }

        public boolean includePlainSaltInEncryptionResults() {
            return true;
        }

    }


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < CLEARED_SYSPROPS.length; i++) {
            setSystemProperty(CLEARED_SYSPROPS[i], null);
        }
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        final Iterator<Map.Entry<String,String>> iter =
            this.savedSystemProperties.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<String,String> entry = iter.next();
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        this.savedSystemProperties.clear();
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    /**
     * Sets (or, if value is null, clears) a system property; its original
     * value is restored in tearDown.
     */
    protected void setSystemProperty(final String name, final String value) {
        if (!this.savedSystemProperties.containsKey(name)) {
            this.savedSystemProperties.put(name, System.getProperty(name));
        }
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
    }


    /**
     * @return a digester explicitly configured with the specified values and
     *         a {@link SequenceSaltGenerator}.
     */
    protected static StandardByteDigester explicitDigester(
            final String algorithm, final int iterations, final int saltSizeBytes) {
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setAlgorithm(algorithm);
        digester.setIterations(iterations);
        digester.setSaltSizeBytes(saltSizeBytes);
        digester.setSaltGenerator(new SequenceSaltGenerator());
        return digester;
    }


    /**
     * Asserts that the calls are not empty and that all of them requested
     * the specified algorithm with the specified provider reference (in its
     * {@link org.jasypt.crypto.ProviderRef#toString()} form).
     */
    protected static void assertCallsUse(final List<RecordingCryptoProvider.Call> calls,
            final String algorithm, final String providerRef) {
        assertFalse(calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(algorithm, call.getAlgorithm());
            assertTrue(call.toString(), call.toString().endsWith(", " + providerRef + ")"));
        }
    }

}
