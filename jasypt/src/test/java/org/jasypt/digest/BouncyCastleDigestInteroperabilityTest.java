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
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.jasypt.crypto.BouncyCastleCryptoProvider;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.golden.GoldenVectorIO;


/**
 * Interoperability between a Bouncy Castle-backed {@link CryptoProvider}
 * ({@link BouncyCastleCryptoProvider}, bcprov-jdk12 1.40) and the default
 * JCA provider for {@link StandardByteDigester} and
 * {@link StandardStringDigester}, with MD5, SHA-1 and SHA-256, 1 and 1000
 * iterations, no salt and 8 bytes of salt, and every combination of the
 * salt position flags:
 * <ul>
 *   <li>with a deterministic salt generator both providers produce the same
 *       digests byte for byte (and the same Base64 / hexadecimal
 *       Strings), and each one's matches() accepts the other's digests
 *       (and rejects a wrong message);</li>
 *   <li>random-salt digests created by one are verified by the other;</li>
 *   <li>the deterministic golden byte digests (generated with the JCA
 *       provider before the SPI existed) are reproduced through Bouncy
 *       Castle.</li>
 * </ul>
 * Every test checks which JCA provider actually served the MessageDigests
 * (<tt>BC</tt> on one side, <tt>SUN</tt> on the other).
 */
public class BouncyCastleDigestInteroperabilityTest extends DigesterPolicyTestSupport {

    private static final String[] ALGORITHMS = { "MD5", "SHA-1", "SHA-256" };
    private static final int[] ITERATIONS = { 1, 1000 };
    private static final int[] SALT_SIZES = { 0, 8 };
    private static final int[] RANDOM_SALT_SIZES = { 8, 16 };
    private static final String[] OUTPUT_TYPES = { "base64", "hexadecimal" };

    private static final byte[][] BYTE_MESSAGES = {
        new byte[0], MESSAGE, allByteValues()
    };
    private static final byte[] WRONG_BYTE_MESSAGE = "This is another message".getBytes();
    private static final String[] STRING_MESSAGES = {
        "", "jasypt", "Caf\u00e9 \u00e0 la cr\u00e8me \u65e5\u672c"
    };
    private static final String WRONG_STRING_MESSAGE = "jasypT";

    private static final String BC = "BC";
    private static final String SUN = "SUN";


    private static byte[] allByteValues() {
        final byte[] bytes = new byte[256];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) i;
        }
        return bytes;
    }


    /**
     * One digester configuration (besides the crypto provider).
     */
    private static final class Config {

        final String algorithm;
        final int iterations;
        final int saltSizeBytes;
        final boolean invertMessage;
        final boolean invertResult;
        /** Deterministic (sequence) salt generator, or the default random one. */
        final boolean fixedSalt;

        Config(final String algorithm, final int iterations, final int saltSizeBytes,
                final boolean invertMessage, final boolean invertResult, final boolean fixedSalt) {
            this.algorithm = algorithm;
            this.iterations = iterations;
            this.saltSizeBytes = saltSizeBytes;
            this.invertMessage = invertMessage;
            this.invertResult = invertResult;
            this.fixedSalt = fixedSalt;
        }

        StandardByteDigester byteDigester(final CryptoProvider provider) {
            final StandardByteDigester digester = new StandardByteDigester();
            digester.setAlgorithm(this.algorithm);
            digester.setIterations(this.iterations);
            digester.setSaltSizeBytes(this.saltSizeBytes);
            digester.setInvertPositionOfSaltInMessageBeforeDigesting(this.invertMessage);
            digester.setInvertPositionOfPlainSaltInEncryptionResults(this.invertResult);
            if (this.fixedSalt) {
                digester.setSaltGenerator(new SequenceSaltGenerator());
            }
            digester.setCryptoProvider(provider);
            return digester;
        }

        StandardStringDigester stringDigester(final CryptoProvider provider,
                final String outputType) {
            final StandardStringDigester digester = new StandardStringDigester();
            digester.setAlgorithm(this.algorithm);
            digester.setIterations(this.iterations);
            digester.setSaltSizeBytes(this.saltSizeBytes);
            digester.setInvertPositionOfSaltInMessageBeforeDigesting(this.invertMessage);
            digester.setInvertPositionOfPlainSaltInEncryptionResults(this.invertResult);
            if (this.fixedSalt) {
                digester.setSaltGenerator(new SequenceSaltGenerator());
            }
            digester.setStringOutputType(outputType);
            digester.setCryptoProvider(provider);
            return digester;
        }

        public String toString() {
            return this.algorithm + ", " + this.iterations + " iterations, salt "
                + this.saltSizeBytes + (this.fixedSalt? " (fixed)" : " (random)")
                + ", invertMessage " + this.invertMessage + ", invertResult " + this.invertResult;
        }

    }


    /** Every configuration with a deterministic salt generator (48). */
    private static List<Config> fixedSaltConfigs() {
        final List<Config> configs = new ArrayList<Config>();
        for (int a = 0; a < ALGORITHMS.length; a++) {
            for (int i = 0; i < ITERATIONS.length; i++) {
                for (int s = 0; s < SALT_SIZES.length; s++) {
                    for (int flags = 0; flags < 4; flags++) {
                        configs.add(new Config(ALGORITHMS[a], ITERATIONS[i], SALT_SIZES[s],
                                (flags & 1) != 0, (flags & 2) != 0, true));
                    }
                }
            }
        }
        return configs;
    }


    /** Configurations with the default (random) salt generator (24). */
    private static List<Config> randomSaltConfigs() {
        final List<Config> configs = new ArrayList<Config>();
        for (int a = 0; a < ALGORITHMS.length; a++) {
            for (int s = 0; s < RANDOM_SALT_SIZES.length; s++) {
                for (int flags = 0; flags < 4; flags++) {
                    configs.add(new Config(ALGORITHMS[a], ITERATIONS[ITERATIONS.length - 1],
                            RANDOM_SALT_SIZES[s], (flags & 1) != 0, (flags & 2) != 0, false));
                }
            }
        }
        return configs;
    }


    private static RecordingCryptoProvider bouncyCastle() {
        return new RecordingCryptoProvider(new BouncyCastleCryptoProvider());
    }


    /**
     * Asserts that the recorder served at least one MessageDigest, all of
     * them for the algorithm and by the JCA provider with the given name.
     */
    private static void assertServedBy(final String label, final RecordingCryptoProvider recorder,
            final String algorithm, final String providerName) {
        final List<RecordingCryptoProvider.Call> calls =
            recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertFalse(label + ": no MessageDigest requested", calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(label + ": " + call, algorithm, call.getAlgorithm());
            assertEquals(label + ": " + call, providerName, call.getServedBy());
        }
    }


    /**
     * Each digester accepts the other's digest of the message and rejects
     * a wrong message.
     */
    private static void assertCrossMatches(final String label, final ByteDigester bc,
            final ByteDigester jca, final byte[] message, final byte[] bcDigest,
            final byte[] jcaDigest) {
        assertTrue(label + ": JCA digest rejected by BC", bc.matches(message, jcaDigest));
        assertTrue(label + ": BC digest rejected by JCA", jca.matches(message, bcDigest));
        assertFalse(label + ": wrong message accepted by BC", bc.matches(WRONG_BYTE_MESSAGE, jcaDigest));
        assertFalse(label + ": wrong message accepted by JCA", jca.matches(WRONG_BYTE_MESSAGE, bcDigest));
    }


    private static void assertCrossMatches(final String label, final StringDigester bc,
            final StringDigester jca, final String message, final String bcDigest,
            final String jcaDigest) {
        assertTrue(label + ": JCA digest rejected by BC", bc.matches(message, jcaDigest));
        assertTrue(label + ": BC digest rejected by JCA", jca.matches(message, bcDigest));
        assertFalse(label + ": wrong message accepted by BC", bc.matches(WRONG_STRING_MESSAGE, jcaDigest));
        assertFalse(label + ": wrong message accepted by JCA", jca.matches(WRONG_STRING_MESSAGE, bcDigest));
    }


    public void testConfigurationsCovered() throws Exception {
        assertEquals(3 * 2 * 2 * 4, fixedSaltConfigs().size());
        assertEquals(3 * 2 * 4, randomSaltConfigs().size());
    }


    public void testByteDigestsAreIdentical() throws Exception {
        final Iterator<Config> iter = fixedSaltConfigs().iterator();
        while (iter.hasNext()) {
            final Config config = iter.next();
            final RecordingCryptoProvider bcRecorder = bouncyCastle();
            final RecordingCryptoProvider jcaRecorder = new RecordingCryptoProvider();
            final StandardByteDigester bc = config.byteDigester(bcRecorder);
            final StandardByteDigester jca = config.byteDigester(jcaRecorder);
            for (int m = 0; m < BYTE_MESSAGES.length; m++) {
                final String label = config + ", message " + m;
                final byte[] bcDigest = bc.digest(BYTE_MESSAGES[m]);
                final byte[] jcaDigest = jca.digest(BYTE_MESSAGES[m]);
                assertTrue(label + ": " + GoldenVectorIO.hex(bcDigest) + " != "
                        + GoldenVectorIO.hex(jcaDigest), Arrays.equals(jcaDigest, bcDigest));
                assertCrossMatches(label, bc, jca, BYTE_MESSAGES[m], bcDigest, jcaDigest);
            }
            assertServedBy(config.toString(), bcRecorder, config.algorithm, BC);
            assertServedBy(config.toString(), jcaRecorder, config.algorithm, SUN);
        }
    }


    public void testStringDigestsAreIdentical() throws Exception {
        final Iterator<Config> iter = fixedSaltConfigs().iterator();
        while (iter.hasNext()) {
            final Config config = iter.next();
            for (int o = 0; o < OUTPUT_TYPES.length; o++) {
                final RecordingCryptoProvider bcRecorder = bouncyCastle();
                final RecordingCryptoProvider jcaRecorder = new RecordingCryptoProvider();
                final StandardStringDigester bc = config.stringDigester(bcRecorder, OUTPUT_TYPES[o]);
                final StandardStringDigester jca = config.stringDigester(jcaRecorder, OUTPUT_TYPES[o]);
                for (int m = 0; m < STRING_MESSAGES.length; m++) {
                    final String label = config + ", " + OUTPUT_TYPES[o] + ", message " + m;
                    final String bcDigest = bc.digest(STRING_MESSAGES[m]);
                    final String jcaDigest = jca.digest(STRING_MESSAGES[m]);
                    assertEquals(label, jcaDigest, bcDigest);
                    assertCrossMatches(label, bc, jca, STRING_MESSAGES[m], bcDigest, jcaDigest);
                }
                final String label = config + ", " + OUTPUT_TYPES[o];
                assertServedBy(label, bcRecorder, config.algorithm, BC);
                assertServedBy(label, jcaRecorder, config.algorithm, SUN);
            }
        }
    }


    /*
     * Random-salt digests are all different, so this is checked through
     * matches() only, in both directions (positive checks cannot pass by
     * chance).
     */
    public void testRandomSaltDigestsVerifyAcrossProviders() throws Exception {
        final Iterator<Config> iter = randomSaltConfigs().iterator();
        while (iter.hasNext()) {
            final Config config = iter.next();
            final String label = config.toString();
            final RecordingCryptoProvider bcRecorder = bouncyCastle();
            final RecordingCryptoProvider jcaRecorder = new RecordingCryptoProvider();

            final StandardByteDigester bcBytes = config.byteDigester(bcRecorder);
            final StandardByteDigester jcaBytes = config.byteDigester(jcaRecorder);
            for (int m = 0; m < BYTE_MESSAGES.length; m++) {
                assertCrossMatches(label + ", byte message " + m, bcBytes, jcaBytes, BYTE_MESSAGES[m],
                        bcBytes.digest(BYTE_MESSAGES[m]), jcaBytes.digest(BYTE_MESSAGES[m]));
            }

            final StandardStringDigester bcStrings = config.stringDigester(bcRecorder, OUTPUT_TYPES[0]);
            final StandardStringDigester jcaStrings = config.stringDigester(jcaRecorder, OUTPUT_TYPES[0]);
            for (int m = 0; m < STRING_MESSAGES.length; m++) {
                assertCrossMatches(label + ", String message " + m, bcStrings, jcaStrings,
                        STRING_MESSAGES[m], bcStrings.digest(STRING_MESSAGES[m]),
                        jcaStrings.digest(STRING_MESSAGES[m]));
            }

            assertEquals(label, 2, bcRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
            assertServedBy(label, bcRecorder, config.algorithm, BC);
            assertServedBy(label, jcaRecorder, config.algorithm, SUN);
        }
    }


    /*
     * The deterministic golden byte digests of all algorithms, iteration
     * counts, salt sizes and salt position flags are reproduced (and
     * matched) through Bouncy Castle.
     */
    public void testBouncyCastleReproducesGoldenByteDigests() throws Exception {
        final Iterator<Map<String, String>> iter =
            GoldenVectorIO.load("/golden/digest-byte.tsv").iterator();
        int checked = 0;
        while (iter.hasNext()) {
            final Map<String, String> r = iter.next();
            final String label = GoldenVectorIO.get(r, "id");
            final String algorithm = GoldenVectorIO.get(r, "algorithm");
            final byte[] plaintext = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "plaintextB64"));
            final byte[] expected = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "digestB64"));

            final RecordingCryptoProvider bcRecorder = bouncyCastle();
            final StandardByteDigester digester = GoldenVectorFactory.byteDigester(r);
            digester.setCryptoProvider(bcRecorder);
            assertTrue(label, Arrays.equals(expected, digester.digest(plaintext)));
            assertTrue(label, digester.matches(plaintext, expected));
            assertServedBy(label, bcRecorder, algorithm, BC);
            checked++;
        }
        // 3 algorithms x 3 iteration counts x 3 salt sizes x 2 fixed modes
        // x 2 x 2 salt position flags x 2 messages
        assertEquals(432, checked);
    }


    /*
     * An explicit security provider is still honoured: only digesters
     * without one are served by Bouncy Castle.
     */
    public void testExplicitProviderNameIsHonoured() throws Exception {
        final RecordingCryptoProvider bcRecorder = bouncyCastle();
        final StandardByteDigester digester = explicitDigester("SHA-256", 1, 0);
        digester.setProviderName(SUN);
        digester.setCryptoProvider(bcRecorder);
        final byte[] digest = digester.digest(MESSAGE);
        assertTrue(Arrays.equals(explicitDigester("SHA-256", 1, 0).digest(MESSAGE), digest));
        assertServedBy("provider name SUN", bcRecorder, "SHA-256", SUN);
    }

}
