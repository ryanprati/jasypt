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
package org.jasypt.encryption.pbe;

import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.jasypt.crypto.BouncyCastleCryptoProvider;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.SimplePBEConfig;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.golden.GoldenVectorIO;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * Interoperability between a Bouncy Castle-backed {@link CryptoProvider}
 * ({@link BouncyCastleCryptoProvider}) and the default JCA provider: what
 * one encrypts the other decrypts, for the algorithms both support, with
 * random and fixed salts, for the byte, String, BigInteger and BigDecimal
 * encryptors (Standard and Pooled on the Bouncy Castle side). Every test
 * also checks which JCA provider actually served the Ciphers and
 * SecretKeyFactories.
 */
public class BouncyCastleCryptoProviderInteroperabilityTest
        extends PBEEncryptorDelegationTestSupport {

    /** Supported by SunJCE and Bouncy Castle 1.40. */
    private static final String[] ALGORITHMS = {
            "PBEWithMD5AndDES", "PBEWithSHA1AndDESede", "PBEWithSHA1AndRC2_40"
    };

    private static final String BC = "BC";
    private static final String SUN_JCE = "SunJCE";
    private static final String FIXED_SALT = "abcdefgh";


    /**
     * A new encryptor configured (through a SimplePBEConfig) with the
     * algorithm, the crypto provider and, optionally, a fixed salt.
     */
    private static Target configure(final Target target, final String algorithm,
            final boolean fixedSalt, final CryptoProvider cryptoProvider) {
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setAlgorithm(algorithm);
        if (fixedSalt) {
            config.setSaltGenerator(new StringFixedSaltGenerator(FIXED_SALT));
        }
        config.setCryptoProvider(cryptoProvider);
        target.setConfig(config);
        return target;
    }


    /** Standard and Pooled byte, String, BigInteger, BigDecimal (8). */
    private static Target[] allTargets() {
        final Target[] standards = standards();
        final Target[] pooled = pooled();
        final Target[] all = new Target[standards.length + pooled.length];
        System.arraycopy(standards, 0, all, 0, standards.length);
        System.arraycopy(pooled, 0, all, standards.length, pooled.length);
        return all;
    }


    private static RecordingCryptoProvider bouncyCastle() {
        return new RecordingCryptoProvider(new BouncyCastleCryptoProvider());
    }


    private static void assertServedBy(final String label, final RecordingCryptoProvider recorder,
            final String algorithm, final String providerName) {
        final String[] methods = {
                RecordingCryptoProvider.GET_SECRET_KEY_FACTORY, RecordingCryptoProvider.GET_CIPHER
        };
        for (int i = 0; i < methods.length; i++) {
            final List<RecordingCryptoProvider.Call> calls = recorder.getCalls(methods[i]);
            assertFalse(label + ": no " + methods[i], calls.isEmpty());
            final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
            while (iter.hasNext()) {
                final RecordingCryptoProvider.Call call = iter.next();
                assertEquals(label + ": " + call, algorithm, call.getAlgorithm());
                assertEquals(label + ": " + call, providerName, call.getServedBy());
            }
        }
    }


    /*
     * Encrypts with 'from' and decrypts with a Standard encryptor of the
     * same type on 'to' (positive checks only: they cannot pass by chance).
     */
    private void checkDirection(final boolean fromBouncyCastle) {
        for (int a = 0; a < ALGORITHMS.length; a++) {
            for (int s = 0; s < 2; s++) {
                final boolean fixedSalt = (s == 1);
                final Target[] sources = allTargets();
                for (int t = 0; t < sources.length; t++) {
                    final String label = sources[t] + " " + ALGORITHMS[a]
                        + (fixedSalt? " fixed salt" : " random salt")
                        + (fromBouncyCastle? " BC -> JCA" : " JCA -> BC");
                    final RecordingCryptoProvider bc = bouncyCastle();
                    final RecordingCryptoProvider jca = new RecordingCryptoProvider();
                    final Target from = configure(sources[t], ALGORITHMS[a], fixedSalt,
                            fromBouncyCastle? bc : jca);
                    final Target to = configure(standards()[t % 4], ALGORITHMS[a], fixedSalt,
                            fromBouncyCastle? jca : bc);
                    // Pooled: one operation per member
                    final int operations = (t < 4? 1 : POOL_SIZE);
                    for (int i = 0; i < operations; i++) {
                        final Object message = from.message();
                        final Object encrypted = from.encrypt(message);
                        assertTrue(label, to.sameMessage(message, to.decrypt(encrypted)));
                    }
                    assertServedBy(label, bc, ALGORITHMS[a], BC);
                    assertServedBy(label, jca, ALGORITHMS[a], SUN_JCE);
                }
            }
        }
    }


    public void testBouncyCastleEncryptsJcaDecrypts() throws Exception {
        checkDirection(true);
    }


    public void testJcaEncryptsBouncyCastleDecrypts() throws Exception {
        checkDirection(false);
    }


    public void testFixedSaltOutputIsIdentical() throws Exception {
        for (int a = 0; a < ALGORITHMS.length; a++) {
            final Target[] bcTargets = standards();
            final Target[] jcaTargets = standards();
            for (int t = 0; t < bcTargets.length; t++) {
                final String label = bcTargets[t] + " " + ALGORITHMS[a];
                final RecordingCryptoProvider bc = bouncyCastle();
                configure(bcTargets[t], ALGORITHMS[a], true, bc);
                configure(jcaTargets[t], ALGORITHMS[a], true, null);
                final Object message = bcTargets[t].message();
                final Object bcEncrypted = bcTargets[t].encrypt(message);
                final Object jcaEncrypted = jcaTargets[t].encrypt(message);
                if (bcEncrypted instanceof byte[]) {
                    assertTrue(label, Arrays.equals((byte[]) jcaEncrypted, (byte[]) bcEncrypted));
                } else {
                    assertEquals(label, jcaEncrypted, bcEncrypted);
                }
                assertServedBy(label, bc, ALGORITHMS[a], BC);
            }
        }
    }


    /*
     * The deterministic golden vectors of the shared algorithms (generated
     * with SunJCE before the SPI existed) are reproduced byte for byte
     * through the Bouncy Castle provider.
     */
    public void testBouncyCastleReproducesGoldenVectors() throws Exception {
        final List<Map<String, String>> vectors = GoldenVectorIO.load("/golden/pbe.tsv");
        final List<String> algorithms = Arrays.asList(ALGORITHMS);
        int checked = 0;
        final Iterator<Map<String, String>> iter = vectors.iterator();
        while (iter.hasNext()) {
            final Map<String, String> r = iter.next();
            if (!"byte".equals(r.get("encryptor")) || !"default".equals(r.get("provider"))
                    || !algorithms.contains(r.get("algorithm"))) {
                continue;
            }
            final String label = r.get("id");
            final byte[] plaintext = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "plaintextB64"));
            final byte[] ciphertext = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "ciphertextB64"));

            final RecordingCryptoProvider bc = bouncyCastle();
            final StandardPBEByteEncryptor encryptor = GoldenVectorFactory.pbeByte(r);
            encryptor.setCryptoProvider(bc);
            assertTrue(label, Arrays.equals(ciphertext, encryptor.encrypt(plaintext)));
            final StandardPBEByteEncryptor decryptor = GoldenVectorFactory.pbeByte(r);
            decryptor.setCryptoProvider(bc);
            assertTrue(label, Arrays.equals(plaintext, decryptor.decrypt(ciphertext)));
            assertServedBy(label, bc, GoldenVectorIO.get(r, "algorithm"), BC);
            checked++;
        }
        // 3 algorithms x 3 iteration counts x 2 fixed modes x 5 messages
        assertEquals(90, checked);
    }


    public void testAlgorithmsMissingInBouncyCastleFailAtInitialization() throws Exception {
        final String[] missing = { STRONG_ALGORITHM, "PBEWithHMACSHA512AndAES_256" };
        for (int a = 0; a < missing.length; a++) {
            final Target target = configure(standardString(), missing[a], false, bouncyCastle());
            try {
                target.initialize();
                fail(missing[a] + " should not be available from Bouncy Castle 1.40");
            } catch (final EncryptionInitializationException expected) {
                // expected
            }
        }
    }

}
