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

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.SimplePBEConfig;
import org.jasypt.iv.RandomIvGenerator;


/**
 * Policy overrides (system properties) of the <tt>pbe.basic</tt>,
 * <tt>pbe.strong</tt> and <tt>pbe.aes256</tt> profiles used by the util
 * text / binary / numeric encryptors, and their precedence: an explicit
 * setter or a PBEConfig value still wins, and the profile is resolved at
 * <tt>initialize()</tt> time.
 * <p>
 * Outputs are checked by decrypting them with explicitly configured
 * Standard encryptors. A "does not decrypt" check accepts an exception or a
 * different value (a wrong key may pass the padding check), so no check can
 * pass or fail by chance.
 * </p>
 */
public class PBEUtilPolicyOverrideTest extends PBEEncryptorDelegationTestSupport {

    private static final String AES256_ALGORITHM = "PBEWithHMACSHA512AndAES_256";

    private static final String SYSPROP_AES256_ITERATIONS =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_AES256, CryptoPolicy.KEY_ITERATIONS);
    private static final String SYSPROP_BASIC_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_BASIC, CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_STRONG_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_STRONG, CryptoPolicy.KEY_ALGORITHM);


    protected void setUp() throws Exception {
        super.setUp();
        setSystemProperty(SYSPROP_AES256_ITERATIONS, null);
        setSystemProperty(SYSPROP_BASIC_ALGORITHM, null);
        setSystemProperty(SYSPROP_STRONG_ALGORITHM, null);
        setSystemProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, null);
    }


    /**
     * A Standard encryptor of the type explicitly configured with the
     * algorithm, iterations and (for AES-256) a RandomIvGenerator.
     */
    private static Target explicit(final int type, final String algorithm, final int iterations) {
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setAlgorithm(algorithm);
        config.setKeyObtentionIterations(Integer.valueOf(iterations));
        if (AES256_ALGORITHM.equals(algorithm)) {
            config.setIvGenerator(new RandomIvGenerator());
        }
        final Target target = standards()[type];
        target.setConfig(config);
        return target;
    }


    private static boolean decrypts(final Target target, final Object encrypted,
            final Object message) {
        try {
            return target.sameMessage(message, target.decrypt(encrypted));
        } catch (final RuntimeException e) {
            return false;
        }
    }


    /**
     * Asserts that the output decrypts with the explicitly configured
     * (algorithm, iterations) and does not with the other ones.
     */
    private static void assertOutputOf(final String label, final int type,
            final Object message, final Object encrypted,
            final String algorithm, final int iterations,
            final String otherAlgorithm, final int otherIterations) {
        assertTrue(label + ": not " + algorithm + "/" + iterations,
                decrypts(explicit(type, algorithm, iterations), encrypted, message));
        assertFalse(label + ": " + otherAlgorithm + "/" + otherIterations,
                decrypts(explicit(type, otherAlgorithm, otherIterations), encrypted, message));
    }


    /*
     * The four util encryptors of the prefix, created and used with the
     * system property set, follow it; the recorded Ciphers use the
     * expected algorithm.
     */
    private void checkUtilOverride(final String prefix, final String sysprop, final String value,
            final String algorithm, final int iterations,
            final String builtInAlgorithm, final int builtInIterations) {
        setSystemProperty(sysprop, value);
        for (int type = BYTE; type <= BIG_DECIMAL; type++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            CryptoProviders.setDefault(recorder);
            final Subject util = util(utilClassName(prefix, type));
            final Object message = util.message();
            final Object encrypted = util.encrypt(message);
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_CIPHER, algorithm);
            CryptoProviders.reset();
            assertOutputOf(util + " with " + sysprop + "=" + value, type, message, encrypted,
                    algorithm, iterations, builtInAlgorithm, builtInIterations);
        }
    }


    public void testAes256IterationsOverride() throws Exception {
        checkUtilOverride("AES256", SYSPROP_AES256_ITERATIONS, "2000",
                AES256_ALGORITHM, 2000, AES256_ALGORITHM, 1000);
    }


    public void testBasicAlgorithmOverride() throws Exception {
        checkUtilOverride("Basic", SYSPROP_BASIC_ALGORITHM, "PBEWithSHA1AndDESede",
                "PBEWithSHA1AndDESede", 1000, "PBEWithMD5AndDES", 1000);
    }


    public void testStrongAlgorithmOverride() throws Exception {
        checkUtilOverride("Strong", SYSPROP_STRONG_ALGORITHM, "PBEWithSHA1AndRC2_40",
                "PBEWithSHA1AndRC2_40", 1000, STRONG_ALGORITHM, 1000);
    }


    public void testBuiltInValuesWithoutOverride() throws Exception {
        final String[] prefixes = { "Basic", "Strong", "AES256" };
        final String[] algorithms = { "PBEWithMD5AndDES", STRONG_ALGORITHM, AES256_ALGORITHM };
        for (int p = 0; p < prefixes.length; p++) {
            for (int type = BYTE; type <= BIG_DECIMAL; type++) {
                final Subject util = util(utilClassName(prefixes[p], type));
                final Object message = util.message();
                assertTrue(util.toString(), decrypts(explicit(type, algorithms[p], 1000),
                        util.encrypt(message), message));
            }
        }
    }


    /** Standard and Pooled targets using the pbe.aes256 profile. */
    private static Target[] aes256Targets() {
        final Target[] standards = standards();
        final Target[] pooled = pooled();
        final Target[] all = new Target[standards.length + pooled.length];
        System.arraycopy(standards, 0, all, 0, standards.length);
        System.arraycopy(pooled, 0, all, standards.length, pooled.length);
        for (int i = 0; i < all.length; i++) {
            all[i].setProfile(CryptoPolicy.PROFILE_PBE_AES256);
        }
        return all;
    }


    public void testExplicitSetterWinsOverSysprop() throws Exception {
        setSystemProperty(SYSPROP_AES256_ITERATIONS, "2000");
        final Target[] targets = aes256Targets();
        for (int i = 0; i < targets.length; i++) {
            targets[i].setPassword(PASSWORD);
            targets[i].setKeyObtentionIterations(1000);
            final Object message = targets[i].message();
            assertOutputOf(targets[i] + " setKeyObtentionIterations(1000)", i % 4, message,
                    targets[i].encrypt(message), AES256_ALGORITHM, 1000, AES256_ALGORITHM, 2000);
        }
    }


    public void testConfigValueWinsOverSysprop() throws Exception {
        setSystemProperty(SYSPROP_AES256_ITERATIONS, "2000");
        final Target[] targets = aes256Targets();
        for (int i = 0; i < targets.length; i++) {
            final SimplePBEConfig config = new SimplePBEConfig();
            config.setPassword(PASSWORD);
            config.setKeyObtentionIterations(Integer.valueOf(1000));
            targets[i].setConfig(config);
            final Object message = targets[i].message();
            assertOutputOf(targets[i] + " config iterations 1000", i % 4, message,
                    targets[i].encrypt(message), AES256_ALGORITHM, 1000, AES256_ALGORITHM, 2000);
        }
    }


    public void testSyspropUsedByProfileWhenNothingElseSet() throws Exception {
        setSystemProperty(SYSPROP_AES256_ITERATIONS, "2000");
        final Target[] targets = aes256Targets();
        for (int i = 0; i < targets.length; i++) {
            targets[i].setPassword(PASSWORD);
            final Object message = targets[i].message();
            assertOutputOf(targets[i] + " profile only", i % 4, message,
                    targets[i].encrypt(message), AES256_ALGORITHM, 2000, AES256_ALGORITHM, 1000);
        }
    }


    public void testSyspropSetAfterConstructionAppliesAtInitialization() throws Exception {
        for (int type = BYTE; type <= BIG_DECIMAL; type++) {
            setSystemProperty(SYSPROP_AES256_ITERATIONS, null);
            final Subject util = util(utilClassName("AES256", type));
            setSystemProperty(SYSPROP_AES256_ITERATIONS, "2000");
            final Object message = util.message();
            assertOutputOf(util + " sysprop after construction", type, message,
                    util.encrypt(message), AES256_ALGORITHM, 2000, AES256_ALGORITHM, 1000);
        }
    }


    public void testSyspropSetAfterInitializationIsIgnored() throws Exception {
        for (int type = BYTE; type <= BIG_DECIMAL; type++) {
            setSystemProperty(SYSPROP_AES256_ITERATIONS, null);
            final Subject util = util(utilClassName("AES256", type));
            final Object message = util.message();
            util.encrypt(message);
            setSystemProperty(SYSPROP_AES256_ITERATIONS, "2000");
            assertOutputOf(util + " sysprop after initialization", type, message,
                    util.encrypt(message), AES256_ALGORITHM, 1000, AES256_ALGORITHM, 2000);
        }
    }

}
