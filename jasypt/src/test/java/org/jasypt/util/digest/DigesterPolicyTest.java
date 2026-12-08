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
package org.jasypt.util.digest;

import java.security.Security;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.DigesterPolicyTestSupport;
import org.jasypt.golden.GoldenVectorIO;


/**
 * The util {@link Digester} takes its defaults from the <tt>digest.plain</tt>
 * profile: the built-in values reproduce the golden vectors (MD5, 1
 * iteration, no salt), system property overrides apply to it, and an
 * algorithm given to a constructor or setter wins over the profile.
 */
public class DigesterPolicyTest extends DigesterPolicyTestSupport {

    private static final String GOLDEN_FILE = "util-digester.tsv";

    private static final String SYSPROP_PLAIN_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_PLAIN, CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_PLAIN_ITERATIONS =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_PLAIN, CryptoPolicy.KEY_ITERATIONS);
    private static final String SYSPROP_PLAIN_SALT_SIZE_BYTES =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_PLAIN, CryptoPolicy.KEY_SALT_SIZE_BYTES);


    protected void setUp() throws Exception {
        super.setUp();
        clearProfileSystemProperties(CryptoPolicy.PROFILE_DIGEST_PLAIN);
    }


    /** Golden digest of the vector with the specified algorithm and message index. */
    private static byte[] golden(final String algorithm, final int message) throws Exception {
        final List<Map<String,String>> vectors = goldenVectors(GOLDEN_FILE, "algorithm", algorithm);
        return GoldenVectorIO.unb64(GoldenVectorIO.get(vectors.get(message), "digestB64"));
    }


    /** Message of the golden vector with the specified message index. */
    private static byte[] goldenMessage(final int message) throws Exception {
        final List<Map<String,String>> vectors = goldenVectors(GOLDEN_FILE, "algorithm", "default");
        return GoldenVectorIO.unb64(GoldenVectorIO.get(vectors.get(message), "plaintextB64"));
    }


    private static void assertDigestEquals(final String message, final byte[] expected,
            final byte[] actual) {
        assertTrue(message, Arrays.equals(expected, actual));
    }


    public void testBuiltInOutputEqualsGoldenVectors() throws Exception {
        final String[] algorithms = { "default", "SHA-1", "SHA-256" };
        for (int a = 0; a < algorithms.length; a++) {
            final Iterator<Map<String,String>> iter =
                goldenVectors(GOLDEN_FILE, "algorithm", algorithms[a]).iterator();
            while (iter.hasNext()) {
                final Map<String,String> vector = iter.next();
                final Digester digester =
                    ("default".equals(algorithms[a]) ? new Digester() : new Digester(algorithms[a]));
                assertDigestEquals(GoldenVectorIO.get(vector, "id"),
                        GoldenVectorIO.unb64(GoldenVectorIO.get(vector, "digestB64")),
                        digester.digest(GoldenVectorIO.unb64(GoldenVectorIO.get(vector, "plaintextB64"))));
            }
        }
    }


    public void testBuiltInOutputEqualsExplicitMd5OneIterationNoSalt() throws Exception {
        final byte[] message = goldenMessage(2);
        assertEquals("MD5", Digester.DEFAULT_ALGORITHM);
        assertDigestEquals("digest.plain built-in",
                explicitDigester(Digester.DEFAULT_ALGORITHM, 1, 0).digest(message),
                new Digester().digest(message));
    }


    public void testAlgorithmSyspropChangesNoArgDigester() throws Exception {
        setSystemProperty(SYSPROP_PLAIN_ALGORITHM, "SHA-256");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recorder);
        final byte[] digest = new Digester().digest(goldenMessage(2));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-256", "ProviderRef[default]");
        assertDigestEquals("digest.plain.algorithm=SHA-256", golden("SHA-256", 2), digest);
    }


    public void testIterationsAndSaltSizeSyspropsApply() throws Exception {
        final byte[] message = goldenMessage(2);
        setSystemProperty(SYSPROP_PLAIN_ITERATIONS, "3");
        assertDigestEquals("digest.plain.iterations=3",
                explicitDigester("MD5", 3, 0).digest(message), new Digester().digest(message));
        setSystemProperty(SYSPROP_PLAIN_SALT_SIZE_BYTES, "8");
        // Random salt (included in the result) + 16 bytes of MD5
        assertEquals(8 + 16, new Digester().digest(message).length);
    }


    public void testConstructorAlgorithmWinsOverProfile() throws Exception {
        setSystemProperty(SYSPROP_PLAIN_ALGORITHM, "SHA-256");
        final byte[] message = goldenMessage(2);
        assertDigestEquals("Digester(SHA-1)", golden("SHA-1", 2),
                new Digester("SHA-1").digest(message));
        assertDigestEquals("Digester(MD5, SUN)", golden("default", 2),
                new Digester("MD5", "SUN").digest(message));
        assertDigestEquals("Digester(MD5, provider)", golden("default", 2),
                new Digester("MD5", Security.getProvider("SUN")).digest(message));
    }


    public void testSetAlgorithmWinsOverProfile() throws Exception {
        setSystemProperty(SYSPROP_PLAIN_ALGORITHM, "SHA-256");
        final Digester digester = new Digester();
        digester.setAlgorithm("SHA-1");
        assertDigestEquals("setAlgorithm(SHA-1)", golden("SHA-1", 2),
                digester.digest(goldenMessage(2)));
    }


    public void testConstructorAlgorithmKeepsProfileIterations() throws Exception {
        setSystemProperty(SYSPROP_PLAIN_ITERATIONS, "3");
        final byte[] message = goldenMessage(2);
        assertDigestEquals("Digester(SHA-1) with digest.plain.iterations=3",
                explicitDigester("SHA-1", 3, 0).digest(message),
                new Digester("SHA-1").digest(message));
    }


    public void testSyspropSetAfterConstructionAppliesAtFirstDigest() throws Exception {
        final Digester digester = new Digester();
        setSystemProperty(SYSPROP_PLAIN_ALGORITHM, "SHA-256");
        final byte[] message = goldenMessage(2);
        assertDigestEquals("sysprop before first digest", golden("SHA-256", 2),
                digester.digest(message));
        setSystemProperty(SYSPROP_PLAIN_ALGORITHM, "SHA-1");
        assertDigestEquals("sysprop after initialization ignored", golden("SHA-256", 2),
                digester.digest(message));
    }


    public void testProviderArgumentsAreRoutedThroughCryptoProvider() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recorder);
        new Digester("SHA-1", "SUN").digest(goldenMessage(1));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[providerName=SUN]");
        recorder.clear();
        new Digester("SHA-1", Security.getProvider("SUN")).digest(goldenMessage(1));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[provider=SUN]");
    }

}
