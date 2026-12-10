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
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.jasypt.crypto.AlgorithmProfile;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;


/**
 * Tests the legacy matching fallback (profile <tt>legacy</tt> key) of
 * {@link StandardByteDigester}, and of {@link StandardStringDigester},
 * which delegates to it.
 */
public class StandardByteDigesterLegacyFallbackTest extends DigesterPolicyTestSupport {

    private static final byte[] WRONG_MESSAGE = "This is another message".getBytes();

    private static final int SALT_SIZE = StandardByteDigester.DEFAULT_SALT_SIZE_BYTES;
    private static final int MD5_LENGTH = 16;
    private static final int SHA256_LENGTH = 32;


    public void testEmptyLegacyListKeepsResultsAndExceptions() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setCryptoProvider(recorder);

        final byte[] digest = digester.digest(MESSAGE);
        assertEquals(SALT_SIZE + MD5_LENGTH, digest.length);
        assertTrue(digester.matches(MESSAGE, digest));
        assertFalse(digester.matches(WRONG_MESSAGE, digest));
        assertTrue(digester.matches(null, null));
        assertFalse(digester.matches(null, digest));
        assertFalse(digester.matches(MESSAGE, null));
        // A digest of the wrong length still fails as before
        assertMatchesFails(digester, MESSAGE, new byte[5]);
        assertMatchesFails(digester, MESSAGE, explicitDigester("SHA-256", 1000, 8).digest(MESSAGE));
        // No legacy digester was ever created
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testRotatedProfileStillMatchesDigestsProducedBeforeRotation() throws Exception {
        final StandardByteDigester before = new StandardByteDigester();
        final byte[] oldDigest = before.digest(MESSAGE);
        assertEquals(SALT_SIZE + MD5_LENGTH, oldDigest.length);

        rotateDefaultDigestToSha256("MD5");
        final StandardByteDigester after = new StandardByteDigester();
        assertTrue(after.matches(MESSAGE, oldDigest));

        // digest() always uses the primary (SHA-256) configuration
        final byte[] newDigest = after.digest(MESSAGE);
        assertEquals(SALT_SIZE + SHA256_LENGTH, newDigest.length);
        assertTrue(after.matches(MESSAGE, newDigest));

        // A wrong message against an old digest: the primary failed (length
        // mismatch) but the legacy entry returned a definite false, so false.
        assertFalse(after.matches(WRONG_MESSAGE, oldDigest));
        // A wrong message against a new digest: the primary returned false
        // (the legacy entry's length failure is swallowed), so false.
        assertFalse(after.matches(WRONG_MESSAGE, newDigest));
    }


    public void testDigestUsesPrimaryConfiguration() throws Exception {
        rotateDefaultDigestToSha256("MD5");
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setSaltGenerator(new SequenceSaltGenerator());
        final byte[] digest = digester.digest(MESSAGE);
        assertEquals(SALT_SIZE + SHA256_LENGTH, digest.length);
        assertTrue(Arrays.equals(explicitDigester("SHA-256", 1000, 8).digest(MESSAGE), digest));
    }


    public void testLegacyEntryWithExplicitIterations() throws Exception {
        final byte[] oldDigest = explicitDigester("MD5", 1, 8).digest(MESSAGE);

        rotateDefaultDigestToSha256("MD5:1");
        final StandardByteDigester withIterations = new StandardByteDigester();
        assertTrue(withIterations.matches(MESSAGE, oldDigest));
        assertFalse(withIterations.matches(WRONG_MESSAGE, oldDigest));

        // Without explicit iterations the entry uses the primary's (1000),
        // which does not match a single-iteration digest (definite false).
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, "MD5");
        final StandardByteDigester inheritedIterations = new StandardByteDigester();
        assertFalse(inheritedIterations.matches(MESSAGE, oldDigest));

        // Entries are tried in order until one matches
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, "SHA-1,MD5,MD5:1");
        final StandardByteDigester several = new StandardByteDigester();
        assertTrue(several.matches(MESSAGE, oldDigest));
        assertTrue(several.matches(MESSAGE, explicitDigester("SHA-1", 1000, 8).digest(MESSAGE)));
    }


    public void testLegacyInitializationFailuresAreSwallowed() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);
        rotateDefaultDigestToSha256("NON-EXISTING-ALGORITHM,MD5");
        final StandardByteDigester digester = new StandardByteDigester();
        assertTrue(digester.matches(MESSAGE, oldDigest));
        // The unknown algorithm failed (not a false), MD5 returned false
        assertFalse(digester.matches(WRONG_MESSAGE, oldDigest));
        final byte[] newDigest = digester.digest(MESSAGE);
        assertFalse(digester.matches(WRONG_MESSAGE, newDigest));
    }


    /*
     * The primary's exception is re-thrown, even with a legacy list, only
     * when every configuration failed: a digest whose length fits no
     * configuration, or legacy entries that cannot be initialized.
     */
    public void testPrimaryExceptionRethrownWhenEveryConfigurationFails() throws Exception {
        rotateDefaultDigestToSha256("MD5,SHA-1:1");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setCryptoProvider(recorder);
        // 8 + 16 (MD5), 8 + 20 (SHA-1), 8 + 32 (SHA-256) bytes: 5 fits none
        assertMatchesFails(digester, MESSAGE, new byte[5]);
        assertMatchesFails(digester, WRONG_MESSAGE, new byte[SALT_SIZE + 64]);
        // Every legacy entry was really tried
        assertEquals(3, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));

        // Legacy entries that cannot even be initialized count as failures
        final byte[] oldDigest = explicitDigester("MD5", 1000, 8).digest(MESSAGE);
        rotateDefaultDigestToSha256("NON-EXISTING-ALGORITHM");
        final StandardByteDigester unusable = new StandardByteDigester();
        assertMatchesFails(unusable, MESSAGE, oldDigest);
        assertMatchesFails(unusable, WRONG_MESSAGE, oldDigest);
        assertFalse(unusable.matches(WRONG_MESSAGE, unusable.digest(MESSAGE)));
    }


    public void testLegacyDigestersAreCreatedLazily() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);

        rotateDefaultDigestToSha256("MD5");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setProviderName("SUN");
        digester.setCryptoProvider(recorder);

        final byte[] newDigest = digester.digest(MESSAGE);
        assertTrue(digester.matches(MESSAGE, newDigest));
        assertEquals(0, md5Requests(recorder).size());

        // First fallback: the MD5 legacy digester is created and initialized,
        // through the same crypto provider and provider name.
        assertTrue(digester.matches(MESSAGE, oldDigest));
        assertEquals(1, md5Requests(recorder).size());
        assertCallsUse(md5Requests(recorder), "MD5", "ProviderRef[providerName=SUN]");

        // ... and reused afterwards
        assertFalse(digester.matches(WRONG_MESSAGE, newDigest));
        assertTrue(digester.matches(MESSAGE, oldDigest));
        assertEquals(1, md5Requests(recorder).size());
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testLegacyDigestersAreCreatedOnceUnderConcurrency() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);

        rotateDefaultDigestToSha256("MD5");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setCryptoProvider(recorder);
        digester.initialize();

        final List<Throwable> failures = Collections.synchronizedList(new ArrayList<Throwable>());
        final Thread[] threads = new Thread[8];
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread() {
                public void run() {
                    try {
                        for (int j = 0; j < 5; j++) {
                            if (!digester.matches(MESSAGE, oldDigest)) {
                                failures.add(new AssertionError("Legacy digest not matched"));
                            }
                        }
                    } catch (final Throwable t) {
                        failures.add(t);
                    }
                }
            };
        }
        for (int i = 0; i < threads.length; i++) {
            threads[i].start();
        }
        for (int i = 0; i < threads.length; i++) {
            threads[i].join();
        }
        assertTrue(failures.toString(), failures.isEmpty());
        assertEquals(1, md5Requests(recorder).size());
    }


    public void testClonesGetResolvedLegacyList() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);

        rotateDefaultDigestToSha256("MD5");
        final StandardByteDigester digester = new StandardByteDigester();
        final StandardByteDigester clone = digester.cloneDigester();
        // The clone keeps the list resolved by the original, even if the
        // policy changes before the clone is initialized.
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, null);
        assertTrue(clone.matches(MESSAGE, oldDigest));
        assertEquals(SALT_SIZE + SHA256_LENGTH, clone.digest(MESSAGE).length);
    }


    public void testExplicitLegacyAlgorithms() throws Exception {
        final byte[] oldDigest = new StandardByteDigester().digest(MESSAGE);

        final StandardByteDigester explicit = new StandardByteDigester();
        explicit.setAlgorithm("SHA-256");
        explicit.setLegacyAlgorithms(CryptoPolicy.parseLegacy("MD5"));
        assertTrue(explicit.matches(MESSAGE, oldDigest));

        // An explicit (empty) list wins over the profile's
        rotateDefaultDigestToSha256("MD5");
        final StandardByteDigester none = new StandardByteDigester();
        none.setLegacyAlgorithms(Collections.<AlgorithmProfile.LegacyAlgorithm>emptyList());
        assertMatchesFails(none, MESSAGE, oldDigest);
    }


    public void testStringDigesterGetsLegacyFallback() throws Exception {
        final String oldDigest = new StandardStringDigester().digest("A string message");

        rotateDefaultDigestToSha256("MD5");
        final StandardStringDigester digester = new StandardStringDigester();
        assertTrue(digester.matches("A string message", oldDigest));
        // The primary failed, the legacy entry returned false
        assertFalse(digester.matches("Another string message", oldDigest));
        final String newDigest = digester.digest("A string message");
        assertTrue(digester.matches("A string message", newDigest));
        assertFalse(digester.matches("Another string message", newDigest));
    }


    private static List<RecordingCryptoProvider.Call> md5Requests(final RecordingCryptoProvider recorder) {
        final List<RecordingCryptoProvider.Call> result = new ArrayList<RecordingCryptoProvider.Call>();
        final List<RecordingCryptoProvider.Call> calls =
            recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        for (int i = 0; i < calls.size(); i++) {
            if ("MD5".equals(calls.get(i).getAlgorithm())) {
                result.add(calls.get(i));
            }
        }
        return result;
    }


    private static void assertMatchesFails(final StandardByteDigester digester,
            final byte[] message, final byte[] digest) {
        try {
            digester.matches(message, digest);
            fail();
        } catch (final EncryptionOperationNotPossibleException e) {
            // expected
        }
    }


    /*
     * The IV generator component of a legacy entry only applies to PBE
     * encryptors: digesters reject it instead of silently ignoring it, both
     * from the policy and when set explicitly.
     */
    public void testLegacyEntryWithIvGeneratorRejected() throws Exception {
        final String[] values = {"MD5::none", "SHA-1, MD5:1000:random"};
        for (int i = 0; i < values.length; i++) {
            setProfileProperty(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_LEGACY, values[i]);
            try {
                new StandardByteDigester().digest(MESSAGE);
                fail("EncryptionInitializationException expected for " + values[i]);
            } catch (final EncryptionInitializationException e) {
                assertTrue(e.getMessage(), e.getMessage().indexOf(values[i]) >= 0);
                assertTrue(e.getMessage(), e.getMessage().indexOf(
                        sysprop(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_LEGACY)) >= 0);
            }
            try {
                new StandardStringDigester().digest("A string message");
                fail("EncryptionInitializationException expected for " + values[i]);
            } catch (final EncryptionInitializationException e) {
                assertTrue(e.getMessage(), e.getMessage().indexOf("IV generator") >= 0);
            }
        }
        setProfileProperty(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_LEGACY, null);

        final StandardByteDigester explicit = new StandardByteDigester();
        try {
            explicit.setLegacyAlgorithms(CryptoPolicy.parseLegacy("MD5:1000, MD5::none"));
            fail("EncryptionInitializationException expected");
        } catch (final EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("MD5::none") >= 0);
        }
        // Still usable: entries without IV generator are accepted
        explicit.setAlgorithm("SHA-256");
        explicit.setLegacyAlgorithms(CryptoPolicy.parseLegacy("MD5:1000"));
        assertTrue(explicit.matches(MESSAGE, new StandardByteDigester().digest(MESSAGE)));
    }

}
