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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.golden.GoldenVectorIO;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.util.password.PasswordEncryptor;


/**
 * Shared fixture for the tests of the crypto provider routing, the profile
 * defaults and the legacy matching fallback of the digesters. Global crypto
 * state is reset before and after every test, the <tt>digest.default</tt>
 * policy system properties and <tt>jasypt.crypto.provider</tt> are cleared
 * before every test, and every system property changed with
 * {@link #setSystemProperty(String, String)} is restored. Also used by the
 * policy tests of the util digester and password encryptors.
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

    private static final String[] PROFILE_KEYS = {
        CryptoPolicy.KEY_ALGORITHM, CryptoPolicy.KEY_ITERATIONS, CryptoPolicy.KEY_SALT_SIZE_BYTES,
        CryptoPolicy.KEY_SECURE_RANDOM_ALGORITHM, CryptoPolicy.KEY_LEGACY, CryptoPolicy.KEY_OUTPUT_TYPE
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
     * @return the system property name of a profile key.
     */
    protected static String sysprop(final String profileName, final String key) {
        return CryptoPolicy.toSystemPropertyName(profileName, key);
    }


    /**
     * Sets (or, if value is null, clears) the system property of a profile
     * key; its original value is restored in tearDown.
     */
    protected void setProfileProperty(final String profileName, final String key,
            final String value) {
        setSystemProperty(sysprop(profileName, key), value);
    }


    /**
     * Rotates profile digest.default to SHA-256 with the given legacy list.
     */
    protected void rotateDefaultDigestToSha256(final String legacy) {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, legacy);
    }


    protected static void assertSetProfileRejected(
            final StandardByteDigester digester, final String profileName) {
        try {
            digester.setProfile(profileName);
            fail("Profile should have been rejected: " + profileName);
        } catch (final IllegalArgumentException e) {
            // expected
        }
    }


    protected static void assertSetProfileRejected(
            final StandardStringDigester digester, final String profileName) {
        try {
            digester.setProfile(profileName);
            fail("Profile should have been rejected: " + profileName);
        } catch (final IllegalArgumentException e) {
            // expected
        }
    }


    /**
     * Clears (until tearDown) the system properties of every key a digest
     * or password profile reads.
     */
    protected void clearProfileSystemProperties(final String profileName) {
        for (int i = 0; i < PROFILE_KEYS.length; i++) {
            setSystemProperty(CryptoPolicy.toSystemPropertyName(profileName, PROFILE_KEYS[i]), null);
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
     * @return a String digester explicitly configured with the specified
     *         values (default salt generator, which includes the plain salt
     *         in the digest, so it can check digests of any salted digester
     *         with the same configuration).
     */
    protected static StandardStringDigester explicitStringDigester(
            final String algorithm, final int iterations, final int saltSizeBytes,
            final String stringOutputType) {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setAlgorithm(algorithm);
        digester.setIterations(iterations);
        digester.setSaltSizeBytes(saltSizeBytes);
        digester.setStringOutputType(stringOutputType);
        return digester;
    }


    /**
     * Asserts that the (salted or unsalted) String digest of the password is
     * verified by the <tt>expected</tt> digester and not by the
     * <tt>other</tt> one, which may either return false or reject the digest
     * with an {@link EncryptionOperationNotPossibleException} (for example
     * when its salt or digest size does not fit the digest length).
     */
    protected static void assertHashVerifiedOnlyBy(final String label, final String password,
            final String hash, final StandardStringDigester expected,
            final StandardStringDigester other) {
        assertTrue(label + ": not verified by its expected configuration",
                expected.matches(password, hash));
        boolean verifiedByOther;
        try {
            verifiedByOther = other.matches(password, hash);
        } catch (final EncryptionOperationNotPossibleException e) {
            verifiedByOther = false;
        }
        assertFalse(label + ": verified by another configuration", verifiedByOther);
    }


    /**
     * @return the golden vectors of the file (in <tt>/golden/</tt>) whose
     *         field <tt>key</tt> equals <tt>value</tt>; fails if there are none.
     */
    protected static List<Map<String,String>> goldenVectors(final String file,
            final String key, final String value) throws Exception {
        final List<Map<String,String>> selected = new ArrayList<Map<String,String>>();
        final Iterator<Map<String,String>> iter = GoldenVectorIO.load("/golden/" + file).iterator();
        while (iter.hasNext()) {
            final Map<String,String> vector = iter.next();
            if (value.equals(vector.get(key))) {
                selected.add(vector);
            }
        }
        assertFalse(file + ": no vector with " + key + "=" + value, selected.isEmpty());
        return selected;
    }


    /**
     * Asserts that the password encryptor checks the <tt>util-random.tsv</tt>
     * golden password vectors of the class (or variant) name: the stored
     * password matches, the wrong one does not and, for the deterministic
     * (unsalted) vectors, encryptPassword() reproduces the stored value.
     */
    protected static void assertGoldenPasswordVectors(final String className,
            final PasswordEncryptor encryptor) throws Exception {
        final Iterator<Map<String,String>> iter =
            goldenVectors("util-random.tsv", "class", className).iterator();
        while (iter.hasNext()) {
            final Map<String,String> vector = iter.next();
            final String id = GoldenVectorIO.get(vector, "id");
            final String ciphertext = GoldenVectorIO.get(vector, "ciphertext");
            final String plaintext =
                GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "plaintextB64"));
            assertTrue(id, encryptor.checkPassword(plaintext, ciphertext));
            assertFalse(id + " (wrong password)", encryptor.checkPassword(
                    GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "wrongB64")), ciphertext));
            if (Boolean.valueOf(GoldenVectorIO.get(vector, "deterministic")).booleanValue()) {
                assertEquals(id + " (deterministic)", ciphertext, encryptor.encryptPassword(plaintext));
            }
        }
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
