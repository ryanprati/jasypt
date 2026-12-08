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
package org.jasypt.util.password;

import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.DigesterPolicyTestSupport;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.golden.GoldenVectorIO;


/**
 * Legacy matching fallback (profile <tt>legacy</tt> key) of the util
 * password encryptors against the random-salt golden password hashes of
 * <tt>util-random.tsv</tt>, produced by the unmodified code:
 * <ul>
 *   <li><tt>password.basic</tt> rotated by system property to SHA-256 with
 *       legacy MD5: every golden {@link BasicPasswordEncryptor} hash still
 *       verifies, new hashes are SHA-256 hashes; without the legacy list
 *       the golden hashes are rejected exactly as a digester with only the
 *       rotated configuration rejects them;</li>
 *   <li>the same for <tt>password.configurable</tt> and every golden
 *       {@link ConfigurablePasswordEncryptor} variant;</li>
 *   <li><tt>password.strong</tt> rotated to SHA-512 with 1000 iterations
 *       and legacy <tt>SHA-256:100000</tt> (a legacy entry with explicit
 *       iterations) still verifies the golden
 *       {@link StrongPasswordEncryptor} hashes.</li>
 * </ul>
 * With a legacy list, the wrong password of every golden vector is
 * rejected with exactly <tt>false</tt> (the legacy entry returns a definite
 * <tt>false</tt>, even though the primary configuration cannot parse the
 * stored hash). Without one, golden hashes are rejected exactly as by a
 * digester with only the primary (rotated) configuration: <tt>false</tt>, or
 * the primary's <tt>EncryptionOperationNotPossibleException</tt> when the
 * stored hash does not have the primary's digest length.
 * System properties are restored and the policy reset in tearDown (see
 * {@link DigesterPolicyTestSupport}).
 */
public class PasswordLegacyFallbackGoldenVectorTest extends DigesterPolicyTestSupport {

    private static final String PASSWORD = "jasypt";
    private static final String WRONG_PASSWORD = "jasypT";
    private static final String BASE64 = "base64";

    private static final String BASIC = "BasicPasswordEncryptor";
    private static final String STRONG = "StrongPasswordEncryptor";
    private static final String CONFIGURABLE = "ConfigurablePasswordEncryptor";
    private static final String PLAIN_DIGEST_VARIANT = "ConfigurablePasswordEncryptor:plainDigest";
    private static final String[] CONFIGURABLE_VARIANTS = {
        CONFIGURABLE,
        "ConfigurablePasswordEncryptor:SHA-1",
        PLAIN_DIGEST_VARIANT,
        "ConfigurablePasswordEncryptor:SHA-256:hexadecimal"
    };

    private static final String[] EMPTY_LEGACY_VALUES = { null, "", " , " };

    private static final String VERIFIED = "result: true";
    private static final String NOT_VERIFIED = "result: false";


    protected void setUp() throws Exception {
        super.setUp();
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_BASIC);
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE);
    }


    private void setProfileProperty(final String profile, final String key, final String value) {
        setSystemProperty(CryptoPolicy.toSystemPropertyName(profile, key), value);
    }


    private void rotate(final String profile, final String algorithm, final String legacy) {
        setProfileProperty(profile, CryptoPolicy.KEY_ALGORITHM, algorithm);
        setProfileProperty(profile, CryptoPolicy.KEY_LEGACY, legacy);
    }


    /** Number of bytes of a Base64 password hash. */
    private static int decodedLength(final String hash) {
        return GoldenVectorIO.unb64(hash).length;
    }


    /**
     * The observable outcome of a password check: the result, or the
     * exception class, message and cause class.
     */
    private static String outcome(final PasswordEncryptor encryptor, final String password,
            final String hash) {
        try {
            return "result: " + encryptor.checkPassword(password, hash);
        } catch (final RuntimeException e) {
            return e.getClass().getName() + ": " + e.getMessage() + " / cause: "
                + (e.getCause() == null ? null : e.getCause().getClass().getName());
        }
    }


    /**
     * A password encryptor with only the specified (primary) configuration:
     * an explicit Base64 String digester (no legacy list) with its own JCA
     * crypto provider, so that it never consults the global default.
     */
    private static PasswordEncryptor primaryOnly(final String algorithm, final int iterations,
            final int saltSizeBytes) {
        final StandardStringDigester digester =
            explicitStringDigester(algorithm, iterations, saltSizeBytes, BASE64);
        digester.setCryptoProvider(new JcaCryptoProvider());
        return new PasswordEncryptor() {
            public String encryptPassword(final String password) {
                return digester.digest(password);
            }
            public boolean checkPassword(final String plainPassword, final String encryptedPassword) {
                return digester.matches(plainPassword, encryptedPassword);
            }
        };
    }


    /**
     * Checks an encryptor whose profile has a (non-empty) legacy list
     * against every golden vector of the class (or variant): the stored
     * password verifies if <tt>storedVerifies</tt> and returns exactly
     * <tt>false</tt> otherwise; the wrong password always returns exactly
     * <tt>false</tt>, never an exception.
     */
    private static void assertGoldenOutcomesWithLegacy(final String label, final String className,
            final PasswordEncryptor rotated, final boolean storedVerifies) throws Exception {
        final Iterator<Map<String,String>> iter =
            goldenVectors("util-random.tsv", "class", className).iterator();
        while (iter.hasNext()) {
            final Map<String,String> vector = iter.next();
            final String id = label + " " + GoldenVectorIO.get(vector, "id");
            final String hash = GoldenVectorIO.get(vector, "ciphertext");
            final String stored = GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "plaintextB64"));
            final String wrong = GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "wrongB64"));
            assertEquals(id, (storedVerifies ? VERIFIED : NOT_VERIFIED), outcome(rotated, stored, hash));
            assertEquals(id + " (wrong password)", NOT_VERIFIED, outcome(rotated, wrong, hash));
        }
    }


    /**
     * Checks an encryptor whose profile has no legacy list against every
     * golden vector of the class (or variant): the stored and the wrong
     * password are rejected exactly as (same result or same exception) by
     * the primary-only reference.
     */
    private static void assertGoldenRejectedAsPrimaryOnly(final String label, final String className,
            final PasswordEncryptor rotated, final PasswordEncryptor primaryOnly) throws Exception {
        final Iterator<Map<String,String>> iter =
            goldenVectors("util-random.tsv", "class", className).iterator();
        while (iter.hasNext()) {
            final Map<String,String> vector = iter.next();
            final String id = label + " " + GoldenVectorIO.get(vector, "id");
            final String hash = GoldenVectorIO.get(vector, "ciphertext");
            assertRejectedAsPrimaryOnly(id, rotated, primaryOnly,
                    GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "plaintextB64")), hash);
            assertRejectedAsPrimaryOnly(id + " (wrong password)", rotated, primaryOnly,
                    GoldenVectorIO.textFromB64(GoldenVectorIO.get(vector, "wrongB64")), hash);
        }
    }


    private static void assertRejectedAsPrimaryOnly(final String id, final PasswordEncryptor rotated,
            final PasswordEncryptor primaryOnly, final String password, final String hash) {
        final String expected = outcome(primaryOnly, password, hash);
        assertFalse(id + ": " + expected, VERIFIED.equals(expected));
        assertEquals(id, expected, outcome(rotated, password, hash));
    }


    /*
     * The MessageDigests requested from the recorder (installed as the
     * global default) have the expected algorithms, in order.
     */
    private static void assertDigestAlgorithms(final String label,
            final RecordingCryptoProvider recorder, final String[] algorithms) {
        final List<RecordingCryptoProvider.Call> calls =
            recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertEquals(label + ": " + calls, algorithms.length, calls.size());
        for (int i = 0; i < algorithms.length; i++) {
            assertEquals(label + ": " + calls, algorithms[i], calls.get(i).getAlgorithm());
        }
    }


    /*
     * password.basic: SHA-256 with legacy MD5 (MD5 with the primary's 1000
     * iterations, the golden configuration).
     */
    public void testRotatedBasicStillVerifiesGoldenHashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_BASIC, "SHA-256", "MD5");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recorder);
        assertGoldenOutcomesWithLegacy("rotated", BASIC, new BasicPasswordEncryptor(), true);
        // Primary on SHA-256, (lazily created) fallback on MD5
        assertDigestAlgorithms(BASIC, recorder, new String[] { "SHA-256", "MD5" });
    }


    public void testRotatedBasicCreatesSha256Hashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_BASIC, "SHA-256", "MD5");
        final BasicPasswordEncryptor encryptor = new BasicPasswordEncryptor();
        final String hash = encryptor.encryptPassword(PASSWORD);
        // 8 bytes of salt + 32 bytes of SHA-256
        assertEquals(8 + 32, decodedLength(hash));
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
        assertFalse(encryptor.checkPassword(WRONG_PASSWORD, hash));
        assertHashVerifiedOnlyBy("rotated password.basic", PASSWORD, hash,
                explicitStringDigester("SHA-256", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    /*
     * Rotating only the algorithm (no legacy list, or an empty / blank one)
     * orphans the golden hashes: they are rejected exactly as a SHA-256
     * digester with the rest of the password.basic configuration rejects
     * them.
     */
    public void testBasicRotationWithoutLegacyListRejectsGoldenHashes() throws Exception {
        for (int e = 0; e < EMPTY_LEGACY_VALUES.length; e++) {
            rotate(CryptoPolicy.PROFILE_PASSWORD_BASIC, "SHA-256", EMPTY_LEGACY_VALUES[e]);
            final String label = "legacy [" + EMPTY_LEGACY_VALUES[e] + "]";
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            CryptoProviders.setDefault(recorder);
            assertGoldenRejectedAsPrimaryOnly(label, BASIC, new BasicPasswordEncryptor(),
                    primaryOnly("SHA-256", 1000, 8));
            // No legacy digester was created
            assertDigestAlgorithms(label, recorder, new String[] { "SHA-256" });
            CryptoProviders.reset();
        }
    }


    /*
     * password.configurable: SHA-256 with legacy MD5. The default and
     * plainDigest variants take their algorithm from the profile and
     * verify through the fallback (plainDigest: MD5 with the explicit 1
     * iteration and no salt); the SHA-1 and SHA-256 variants set their
     * algorithm explicitly and verify with the primary configuration.
     */
    public void testRotatedConfigurableStillVerifiesGoldenHashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE, "SHA-256", "MD5");
        for (int v = 0; v < CONFIGURABLE_VARIANTS.length; v++) {
            assertGoldenOutcomesWithLegacy("rotated", CONFIGURABLE_VARIANTS[v],
                    GoldenVectorFactory.passwordEncryptor(CONFIGURABLE_VARIANTS[v]), true);
        }
    }


    public void testRotatedConfigurableCreatesSha256Hashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE, "SHA-256", "MD5");

        final PasswordEncryptor encryptor = GoldenVectorFactory.passwordEncryptor(CONFIGURABLE);
        final String hash = encryptor.encryptPassword(PASSWORD);
        // 8 bytes of salt + 32 bytes of SHA-256
        assertEquals(8 + 32, decodedLength(hash));
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
        assertFalse(encryptor.checkPassword(WRONG_PASSWORD, hash));
        assertHashVerifiedOnlyBy("rotated password.configurable", PASSWORD, hash,
                explicitStringDigester("SHA-256", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));

        final PasswordEncryptor plain = GoldenVectorFactory.passwordEncryptor(PLAIN_DIGEST_VARIANT);
        final String plainHash = plain.encryptPassword(PASSWORD);
        // Unsalted SHA-256
        assertEquals(32, decodedLength(plainHash));
        assertTrue(plain.checkPassword(PASSWORD, plainHash));
        assertFalse(plain.checkPassword(WRONG_PASSWORD, plainHash));
        assertEquals(explicitStringDigester("SHA-256", 1, 0, BASE64).digest(PASSWORD), plainHash);
    }


    public void testConfigurableRotationWithoutLegacyListRejectsGoldenHashes() throws Exception {
        for (int e = 0; e < EMPTY_LEGACY_VALUES.length; e++) {
            rotate(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE, "SHA-256", EMPTY_LEGACY_VALUES[e]);
            final String label = "legacy [" + EMPTY_LEGACY_VALUES[e] + "]";
            assertGoldenRejectedAsPrimaryOnly(label, CONFIGURABLE,
                    GoldenVectorFactory.passwordEncryptor(CONFIGURABLE),
                    primaryOnly("SHA-256", 1000, 8));
            assertGoldenRejectedAsPrimaryOnly(label, PLAIN_DIGEST_VARIANT,
                    GoldenVectorFactory.passwordEncryptor(PLAIN_DIGEST_VARIANT),
                    primaryOnly("SHA-256", 1, 0));
        }
    }


    /*
     * password.strong: SHA-512 with 1000 iterations, legacy SHA-256 with
     * the explicit 100000 iterations of the golden configuration.
     */
    public void testRotatedStrongWithLegacyIterationsStillVerifiesGoldenHashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_STRONG, "SHA-512", "SHA-256:100000");
        setProfileProperty(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ITERATIONS, "1000");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recorder);
        final StrongPasswordEncryptor encryptor = new StrongPasswordEncryptor();
        assertGoldenOutcomesWithLegacy("rotated", STRONG, encryptor, true);
        assertDigestAlgorithms(STRONG, recorder, new String[] { "SHA-512", "SHA-256" });

        final String hash = encryptor.encryptPassword(PASSWORD);
        // 16 bytes of salt + 64 bytes of SHA-512
        assertEquals(16 + 64, decodedLength(hash));
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
        assertFalse(encryptor.checkPassword(WRONG_PASSWORD, hash));
        assertHashVerifiedOnlyBy("rotated password.strong", PASSWORD, hash,
                explicitStringDigester("SHA-512", 1000, 16, BASE64),
                explicitStringDigester("SHA-512", 100000, 16, BASE64));
    }


    /*
     * The legacy entry's explicit iterations are what make the golden
     * hashes verify: without them the entry uses the primary's 1000
     * iterations, so it returns a definite false for the stored password
     * too (the SHA-512 primary cannot parse the hash, but there is a legacy
     * answer, so no exception).
     */
    public void testStrongLegacyEntryWithoutIterationsRejectsGoldenHashes() throws Exception {
        rotate(CryptoPolicy.PROFILE_PASSWORD_STRONG, "SHA-512", "SHA-256");
        setProfileProperty(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ITERATIONS, "1000");
        assertGoldenOutcomesWithLegacy("legacy SHA-256", STRONG, new StrongPasswordEncryptor(), false);
    }

}
