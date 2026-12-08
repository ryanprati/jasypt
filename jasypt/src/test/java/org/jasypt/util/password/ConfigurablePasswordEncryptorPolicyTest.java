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

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.digest.DigesterPolicyTestSupport;
import org.jasypt.digest.config.SimpleStringDigesterConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.golden.GoldenVectorIO;


/**
 * {@link ConfigurablePasswordEncryptor} takes its defaults from the
 * <tt>password.configurable</tt> profile: system property overrides change
 * them, while <tt>setPlainDigest(true)</tt>, the <tt>setX()</tt> methods
 * and a config object always win; <tt>setPlainDigest(false)</tt> leaves the
 * iterations and salt size to the config object or the profile, resolved at
 * first use. Hashes are checked with
 * explicitly configured String digesters.
 */
public class ConfigurablePasswordEncryptorPolicyTest extends DigesterPolicyTestSupport {

    private static final String PASSWORD = "jasypt";
    private static final String BASE64 = "base64";
    private static final String HEXADECIMAL = "hexadecimal";

    private static final String PLAIN_DIGEST_VARIANT = "ConfigurablePasswordEncryptor:plainDigest";
    private static final String[] GOLDEN_VARIANTS = {
        "ConfigurablePasswordEncryptor",
        "ConfigurablePasswordEncryptor:SHA-1",
        PLAIN_DIGEST_VARIANT,
        "ConfigurablePasswordEncryptor:SHA-256:hexadecimal"
    };

    private static final String SYSPROP_ALGORITHM = sysprop(CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_ITERATIONS = sysprop(CryptoPolicy.KEY_ITERATIONS);
    private static final String SYSPROP_SALT_SIZE_BYTES = sysprop(CryptoPolicy.KEY_SALT_SIZE_BYTES);
    private static final String SYSPROP_OUTPUT_TYPE = sysprop(CryptoPolicy.KEY_OUTPUT_TYPE);


    protected void setUp() throws Exception {
        super.setUp();
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE);
    }


    private static String sysprop(final String key) {
        return CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE, key);
    }


    /** Sets profile overrides of all four keys (SHA-1, 2000, 16, hexadecimal). */
    private void overrideAllKeys() {
        setSystemProperty(SYSPROP_ALGORITHM, "SHA-1");
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        setSystemProperty(SYSPROP_SALT_SIZE_BYTES, "16");
        setSystemProperty(SYSPROP_OUTPUT_TYPE, HEXADECIMAL);
    }


    /** Golden (unsalted MD5) plain digest of PASSWORD. */
    private static String goldenPlainDigest() throws Exception {
        return GoldenVectorIO.get(
                goldenVectors("util-random.tsv", "id", "util-password-" + PLAIN_DIGEST_VARIANT + "-p1").get(0),
                "ciphertext");
    }


    public void testGoldenVectorsStillVerify() throws Exception {
        for (int i = 0; i < GOLDEN_VARIANTS.length; i++) {
            assertGoldenPasswordVectors(GOLDEN_VARIANTS[i],
                    GoldenVectorFactory.passwordEncryptor(GOLDEN_VARIANTS[i]));
        }
    }


    public void testBuiltInDefaults() throws Exception {
        assertHashVerifiedOnlyBy("built-in", PASSWORD,
                new ConfigurablePasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1, 8, BASE64));
    }


    public void testAlgorithmOverride() throws Exception {
        setSystemProperty(SYSPROP_ALGORITHM, "SHA-1");
        assertHashVerifiedOnlyBy("password.configurable.algorithm=SHA-1", PASSWORD,
                new ConfigurablePasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("SHA-1", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testIterationsOverride() throws Exception {
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        assertHashVerifiedOnlyBy("password.configurable.iterations=2000", PASSWORD,
                new ConfigurablePasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 2000, 8, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testSaltSizeOverride() throws Exception {
        setSystemProperty(SYSPROP_SALT_SIZE_BYTES, "16");
        final String hash = new ConfigurablePasswordEncryptor().encryptPassword(PASSWORD);
        // 16 bytes of salt + 16 bytes of MD5, Base64-encoded
        assertEquals(44, hash.length());
        assertHashVerifiedOnlyBy("password.configurable.saltSizeBytes=16", PASSWORD, hash,
                explicitStringDigester("MD5", 1000, 16, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testOutputTypeOverride() throws Exception {
        setSystemProperty(SYSPROP_OUTPUT_TYPE, HEXADECIMAL);
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        final String hash = encryptor.encryptPassword(PASSWORD);
        // (8 bytes of salt + 16 bytes of MD5) in hexadecimal
        assertTrue(hash, hash.matches("[0-9A-F]{48}"));
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
        assertHashVerifiedOnlyBy("password.configurable.outputType=hexadecimal", PASSWORD, hash,
                explicitStringDigester("MD5", 1000, 8, HEXADECIMAL),
                explicitStringDigester("MD5", 1, 8, HEXADECIMAL));
    }


    public void testSyspropSetAfterConstructionAppliesAtFirstUse() throws Exception {
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        final String hash = encryptor.encryptPassword(PASSWORD);
        setSystemProperty(SYSPROP_ITERATIONS, "3000");
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
        assertHashVerifiedOnlyBy("sysprop before first use", PASSWORD, hash,
                explicitStringDigester("MD5", 2000, 8, BASE64),
                explicitStringDigester("MD5", 3000, 8, BASE64));
    }


    public void testPlainDigestTrueWinsOverProfileIterationsAndSaltSize() throws Exception {
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        setSystemProperty(SYSPROP_SALT_SIZE_BYTES, "16");
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setPlainDigest(true);
        final String hash = encryptor.encryptPassword(PASSWORD);
        // Deterministic, unsalted, single-iteration MD5
        assertEquals(goldenPlainDigest(), hash);
        assertEquals(explicitStringDigester("MD5", 1, 0, BASE64).digest(PASSWORD), hash);
        assertEquals(hash, encryptor.encryptPassword(PASSWORD));
        assertGoldenPasswordVectors(PLAIN_DIGEST_VARIANT, encryptor);
    }


    public void testPlainDigestTrueKeepsProfileAlgorithmAndOutputType() throws Exception {
        // The toggle only fixes iterations and salt size
        overrideAllKeys();
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setPlainDigest(true);
        assertEquals(explicitStringDigester("SHA-1", 1, 0, HEXADECIMAL).digest(PASSWORD),
                encryptor.encryptPassword(PASSWORD));
    }


    public void testPlainDigestFalseTakesProfileValues() throws Exception {
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        setSystemProperty(SYSPROP_SALT_SIZE_BYTES, "16");
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setPlainDigest(true);
        encryptor.setPlainDigest(false);
        assertHashVerifiedOnlyBy("setPlainDigest(false) with profile overrides", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 2000, 16, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testPlainDigestFalseUsesBuiltInValuesWithoutOverrides() throws Exception {
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setPlainDigest(false);
        assertGoldenPasswordVectors("ConfigurablePasswordEncryptor", encryptor);
        assertHashVerifiedOnlyBy("setPlainDigest(false) built-in", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1, 8, BASE64));
    }


    public void testPlainDigestFalseResolvesProfileAtFirstUse() throws Exception {
        // No values are copied when the setter runs: an override set before
        // the first use applies
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setPlainDigest(false);
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        setSystemProperty(SYSPROP_SALT_SIZE_BYTES, "16");
        assertHashVerifiedOnlyBy("override after setPlainDigest(false)", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 2000, 16, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testPlainDigestFalseLetsConfigValuesApply() throws Exception {
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setIterations(Integer.valueOf(500));
        config.setSaltSizeBytes(Integer.valueOf(4));
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setConfig(config);
        encryptor.setPlainDigest(false);
        assertHashVerifiedOnlyBy("setPlainDigest(false) + config", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 500, 4, BASE64),
                explicitStringDigester("MD5", 2000, 8, BASE64));
    }


    public void testPlainDigestTrueWinsOverConfigValues() throws Exception {
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setIterations(Integer.valueOf(500));
        config.setSaltSizeBytes(Integer.valueOf(4));
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setConfig(config);
        encryptor.setPlainDigest(true);
        assertEquals(goldenPlainDigest(), encryptor.encryptPassword(PASSWORD));
    }


    public void testSetPlainDigestAfterFirstUseIsRejected() throws Exception {
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        final String hash = encryptor.encryptPassword(PASSWORD);
        try {
            encryptor.setPlainDigest(true);
            fail("setPlainDigest(true) after first use should have been rejected");
        } catch (final AlreadyInitializedException e) {
            // expected
        }
        try {
            encryptor.setPlainDigest(false);
            fail("setPlainDigest(false) after first use should have been rejected");
        } catch (final AlreadyInitializedException e) {
            // expected
        }
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
    }


    public void testConfigValuesWinOverProfile() throws Exception {
        overrideAllKeys();
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setAlgorithm("SHA-256");
        config.setIterations(Integer.valueOf(500));
        config.setSaltSizeBytes(Integer.valueOf(4));
        config.setStringOutputType(BASE64);
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setConfig(config);
        assertHashVerifiedOnlyBy("config values", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("SHA-256", 500, 4, BASE64),
                explicitStringDigester("SHA-1", 2000, 16, BASE64));
    }


    public void testPartialConfigFallsBackToProfile() throws Exception {
        setSystemProperty(SYSPROP_ITERATIONS, "2000");
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setAlgorithm("SHA-256");
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setConfig(config);
        assertHashVerifiedOnlyBy("config algorithm + profile iterations", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("SHA-256", 2000, 8, BASE64),
                explicitStringDigester("SHA-256", 1000, 8, BASE64));
    }


    public void testSettersWinOverProfile() throws Exception {
        overrideAllKeys();
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setAlgorithm("SHA-256");
        encryptor.setStringOutputType(BASE64);
        assertHashVerifiedOnlyBy("setAlgorithm(SHA-256) + setStringOutputType(base64)", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("SHA-256", 2000, 16, BASE64),
                explicitStringDigester("SHA-1", 2000, 16, BASE64));
    }


    public void testSetAlgorithmWinsOverProfileAlgorithm() throws Exception {
        setSystemProperty(SYSPROP_ALGORITHM, "SHA-1");
        final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
        encryptor.setAlgorithm("SHA-256");
        assertHashVerifiedOnlyBy("setAlgorithm(SHA-256)", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("SHA-256", 1000, 8, BASE64),
                explicitStringDigester("SHA-1", 1000, 8, BASE64));
    }

}
