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

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Properties;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import junit.framework.TestCase;

import org.jasypt.exceptions.EncryptionInitializationException;


/**
 * <p>
 * Precedence, environment name mapping, file loading, validation, legacy
 * parsing, format-bound rejection and reset behaviour of {@link CryptoPolicy}.
 * </p>
 * <p>
 * Environment variables are never mutated: environment values are injected
 * through {@link CryptoPolicy.PropertiesSource}. No
 * <tt>jasypt-crypto.properties</tt> is put on the default test classpath;
 * files are generated in temporary directories.
 * </p>
 */
public class CryptoPolicyTest extends TestCase {

    private static final String SYSPROP_RANDOM_SALT =
        "jasypt.crypto.random.salt.secureRandomAlgorithm";

    private Properties sys;
    private Properties env;
    private Properties file;
    private CryptoPolicy policy;

    private ClassLoader previousContextClassLoader;
    private String previousConfigProperty;
    private String previousRandomSaltProperty;
    private File tempDir;


    protected void setUp() throws Exception {
        super.setUp();
        this.sys = new Properties();
        this.env = new Properties();
        this.file = new Properties();
        this.policy = new CryptoPolicy(
                new CryptoPolicy.PropertiesSource(this.sys, "test system properties"),
                new CryptoPolicy.PropertiesSource(this.env, "test environment"),
                new CryptoPolicy.PropertiesSource(this.file, "test file"));
        this.previousContextClassLoader = Thread.currentThread().getContextClassLoader();
        this.previousConfigProperty = System.getProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG);
        this.previousRandomSaltProperty = System.getProperty(SYSPROP_RANDOM_SALT);
        CryptoPolicy.reset();
    }


    private static void restoreProperty(final String name, final String value) {
        if (value == null) {
            System.getProperties().remove(name);
        } else {
            System.setProperty(name, value);
        }
    }


    protected void tearDown() throws Exception {
        Thread.currentThread().setContextClassLoader(this.previousContextClassLoader);
        restoreProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, this.previousConfigProperty);
        restoreProperty(SYSPROP_RANDOM_SALT, this.previousRandomSaltProperty);
        CryptoPolicy.reset();
        if (this.tempDir != null) {
            deleteRecursively(this.tempDir);
        }
        super.tearDown();
    }


    private static void deleteRecursively(final File f) {
        final File[] children = f.listFiles();
        if (children != null) {
            for (int i = 0; i < children.length; i++) {
                deleteRecursively(children[i]);
            }
        }
        f.delete();
    }


    private File getTempDir() throws IOException {
        if (this.tempDir == null) {
            this.tempDir = File.createTempFile("jasypt-crypto-policy", "");
            if (!this.tempDir.delete() || !this.tempDir.mkdirs()) {
                throw new IOException("Cannot create temp dir " + this.tempDir);
            }
        }
        return this.tempDir;
    }


    private static void writeProperties(final File target, final Properties properties) throws IOException {
        final OutputStream out = new FileOutputStream(target);
        try {
            properties.store(out, null);
        } finally {
            out.close();
        }
    }


    private static void assertInvalid(final CryptoPolicy policy, final String profile,
            final String[] expectedFragments) {
        try {
            policy.getProfile(profile);
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            for (int i = 0; i < expectedFragments.length; i++) {
                assertTrue(e.getMessage(), e.getMessage().indexOf(expectedFragments[i]) >= 0);
            }
        }
    }


    // ---------------------------------------------------------------------
    // Constants and name mapping
    // ---------------------------------------------------------------------

    public void testConstants() {
        assertEquals("algorithm", CryptoPolicy.KEY_ALGORITHM);
        assertEquals("iterations", CryptoPolicy.KEY_ITERATIONS);
        assertEquals("saltSizeBytes", CryptoPolicy.KEY_SALT_SIZE_BYTES);
        assertEquals("ivGenerator", CryptoPolicy.KEY_IV_GENERATOR);
        assertEquals("ivSizeBytes", CryptoPolicy.KEY_IV_SIZE_BYTES);
        assertEquals("secureRandomAlgorithm", CryptoPolicy.KEY_SECURE_RANDOM_ALGORITHM);
        assertEquals("legacy", CryptoPolicy.KEY_LEGACY);
        assertEquals("outputType", CryptoPolicy.KEY_OUTPUT_TYPE);
        assertEquals("jasypt.crypto.", CryptoPolicy.SYSTEM_PROPERTY_PREFIX);
        assertEquals("JASYPT_CRYPTO_", CryptoPolicy.ENVIRONMENT_VARIABLE_PREFIX);
        assertEquals("jasypt.crypto.config", CryptoPolicy.SYSTEM_PROPERTY_CONFIG);
        assertEquals("jasypt-crypto.properties", CryptoPolicy.CONFIG_RESOURCE_NAME);
    }


    public void testSystemPropertyNames() {
        assertEquals("jasypt.crypto.pbe.default.saltSizeBytes",
                CryptoPolicy.toSystemPropertyName("pbe.default", "saltSizeBytes"));
        assertEquals("jasypt.crypto.password.rfc2307.ssha.algorithm",
                CryptoPolicy.toSystemPropertyName("password.rfc2307.ssha", "algorithm"));
    }


    public void testEnvironmentVariableNames() {
        // Examples from jasypt/docs/crypto-inventory.md
        assertEquals("JASYPT_CRYPTO_PBE_DEFAULT_SALT_SIZE_BYTES",
                CryptoPolicy.toEnvironmentVariableName("pbe.default", "saltSizeBytes"));
        assertEquals("JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_ALGORITHM",
                CryptoPolicy.toEnvironmentVariableName("password.rfc2307.ssha", "algorithm"));
        assertEquals("JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM",
                CryptoPolicy.toEnvironmentVariableName("random.salt", "secureRandomAlgorithm"));
        assertEquals("JASYPT_CRYPTO_PBE_AES256_IV_GENERATOR",
                CryptoPolicy.toEnvironmentVariableName("pbe.aes256", "ivGenerator"));
        assertEquals("JASYPT_CRYPTO_PBE_DEFAULT_IV_SIZE_BYTES",
                CryptoPolicy.toEnvironmentVariableName("pbe.default", "ivSizeBytes"));
        assertEquals("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS",
                CryptoPolicy.toEnvironmentVariableName("pbe.default", "iterations"));
        assertEquals("JASYPT_CRYPTO_DIGEST_PLAIN_OUTPUT_TYPE",
                CryptoPolicy.toEnvironmentVariableName("digest.plain", "outputType"));
        assertEquals("JASYPT_CRYPTO_DIGEST_PLAIN_LEGACY",
                CryptoPolicy.toEnvironmentVariableName("digest.plain", "legacy"));
        // Hyphens in (custom) profile names
        assertEquals("JASYPT_CRYPTO_MY_PROFILE_X_ALGORITHM",
                CryptoPolicy.toEnvironmentVariableName("my-profile.x", "algorithm"));
    }


    // ---------------------------------------------------------------------
    // Precedence
    // ---------------------------------------------------------------------

    public void testDefaultWhenNothingConfigured() {
        assertEquals(CryptoPolicy.getBuiltInProfile("pbe.default"), this.policy.getProfile("pbe.default"));
    }


    public void testFileOverridesDefault() {
        this.file.setProperty("jasypt.crypto.pbe.default.iterations", "3000");
        assertEquals(3000, this.policy.getProfile("pbe.default").getIterations());
    }


    public void testEnvironmentOverridesFile() {
        this.file.setProperty("jasypt.crypto.pbe.default.iterations", "3000");
        this.env.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "2000");
        assertEquals(2000, this.policy.getProfile("pbe.default").getIterations());
    }


    public void testSystemPropertyOverridesEnvironment() {
        this.file.setProperty("jasypt.crypto.pbe.default.iterations", "3000");
        this.env.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "2000");
        this.sys.setProperty("jasypt.crypto.pbe.default.iterations", "1500");
        assertEquals(1500, this.policy.getProfile("pbe.default").getIterations());
    }


    public void testEnvironmentIsLookedUpByMappedNameOnly() {
        // Dotted names in the environment source are not used
        this.env.setProperty("jasypt.crypto.pbe.default.iterations", "2000");
        assertEquals(1000, this.policy.getProfile("pbe.default").getIterations());
        // Upper snake names in system properties/file are not used
        this.sys.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "2000");
        this.file.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "2000");
        assertEquals(1000, this.policy.getProfile("pbe.default").getIterations());
    }


    public void testPrecedenceIsPerKey() {
        this.sys.setProperty("jasypt.crypto.pbe.aes256.algorithm", "PBEWithHMACSHA256AndAES_128");
        this.env.setProperty("JASYPT_CRYPTO_PBE_AES256_ITERATIONS", "5000");
        this.file.setProperty("jasypt.crypto.pbe.aes256.saltSizeBytes", "16");
        this.file.setProperty("jasypt.crypto.pbe.aes256.ivSizeBytes", "32");
        this.env.setProperty("JASYPT_CRYPTO_PBE_AES256_SECURE_RANDOM_ALGORITHM", "NativePRNG");
        this.sys.setProperty("jasypt.crypto.pbe.aes256.outputType", "hexadecimal");
        this.file.setProperty("jasypt.crypto.pbe.aes256.legacy", "PBEWithMD5AndDES:1000, PBEWithMD5AndTripleDES");
        this.env.setProperty("JASYPT_CRYPTO_PBE_AES256_IV_GENERATOR", "none");

        final AlgorithmProfile profile = this.policy.getProfile("pbe.aes256");
        assertEquals("pbe.aes256", profile.getName());
        assertEquals("PBEWithHMACSHA256AndAES_128", profile.getAlgorithm());
        assertEquals(5000, profile.getIterations());
        assertEquals(16, profile.getSaltSizeBytes());
        assertEquals(32, profile.getIvSizeBytes());
        assertEquals("NativePRNG", profile.getSecureRandomAlgorithm());
        assertEquals("hexadecimal", profile.getOutputType());
        assertEquals("none", profile.getIvGenerator());
        assertEquals(2, profile.getLegacyAlgorithms().size());
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("PBEWithMD5AndDES", Integer.valueOf(1000)),
                profile.getLegacyAlgorithms().get(0));
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("PBEWithMD5AndTripleDES", null),
                profile.getLegacyAlgorithms().get(1));

        // Other profiles are not affected
        assertEquals(CryptoPolicy.getBuiltInProfile("pbe.default"), this.policy.getProfile("pbe.default"));
    }


    public void testSourcesAreConsultedOnEveryGet() {
        assertEquals("SHA1PRNG", this.policy.getProfile("random.salt").getSecureRandomAlgorithm());
        this.sys.setProperty(SYSPROP_RANDOM_SALT, "NativePRNG");
        assertEquals("NativePRNG", this.policy.getProfile("random.salt").getSecureRandomAlgorithm());
        this.sys.remove(SYSPROP_RANDOM_SALT);
        assertEquals("SHA1PRNG", this.policy.getProfile("random.salt").getSecureRandomAlgorithm());
    }


    public void testValuesAreTrimmedAndNormalized() {
        this.sys.setProperty("jasypt.crypto.pbe.default.algorithm", "  PBEWithMD5AndTripleDES ");
        this.sys.setProperty("jasypt.crypto.pbe.default.iterations", " 2000 ");
        this.sys.setProperty("jasypt.crypto.pbe.default.ivGenerator", "RANDOM");
        this.sys.setProperty("jasypt.crypto.pbe.default.outputType", "HexaDecimal");
        final AlgorithmProfile profile = this.policy.getProfile("pbe.default");
        assertEquals("PBEWithMD5AndTripleDES", profile.getAlgorithm());
        assertEquals(2000, profile.getIterations());
        assertEquals(AlgorithmProfile.IV_GENERATOR_RANDOM, profile.getIvGenerator());
        assertEquals(AlgorithmProfile.OUTPUT_TYPE_HEXADECIMAL, profile.getOutputType());
    }


    public void testZeroSizesAllowed() {
        this.sys.setProperty("jasypt.crypto.digest.default.saltSizeBytes", "0");
        this.sys.setProperty("jasypt.crypto.pbe.default.ivSizeBytes", "0");
        assertEquals(0, this.policy.getProfile("digest.default").getSaltSizeBytes());
        assertEquals(0, this.policy.getProfile("pbe.default").getIvSizeBytes());
    }


    public void testNonApplicableKeysAreIgnored() {
        this.sys.setProperty("jasypt.crypto.digest.default.ivGenerator", "bogus");
        this.sys.setProperty("jasypt.crypto.digest.default.ivSizeBytes", "bogus");
        this.sys.setProperty("jasypt.crypto.random.salt.algorithm", "MD5");
        this.sys.setProperty("jasypt.crypto.random.salt.iterations", "bogus");
        this.sys.setProperty("jasypt.crypto.digest.plain.outputType", "hexadecimal");
        this.sys.setProperty("jasypt.crypto.digest.plain.secureRandomAlgorithm", "NativePRNG");
        assertEquals(CryptoPolicy.getBuiltInProfile("digest.default"), this.policy.getProfile("digest.default"));
        assertEquals(CryptoPolicy.getBuiltInProfile("random.salt"), this.policy.getProfile("random.salt"));
        assertEquals(CryptoPolicy.getBuiltInProfile("digest.plain"), this.policy.getProfile("digest.plain"));
    }


    public void testNullSourcesMeanNone() {
        final CryptoPolicy empty = new CryptoPolicy(null, null, null);
        assertEquals(CryptoPolicy.getBuiltInProfile("pbe.strong"), empty.getProfile("pbe.strong"));
    }


    public void testEnvironmentSourceReadsProcessEnvironment() {
        final CryptoPolicy.EnvironmentSource source = new CryptoPolicy.EnvironmentSource();
        assertEquals(System.getenv("PATH"), source.get("PATH"));
        assertNull(source.get("JASYPT_CRYPTO_SURELY_NOT_SET_IN_TEST_ENVIRONMENT"));
    }


    public void testSystemPropertySourceReadsSystemProperties() {
        final CryptoPolicy.SystemPropertySource source = new CryptoPolicy.SystemPropertySource();
        assertEquals(System.getProperty("java.version"), source.get("java.version"));
    }


    // ---------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------

    public void testNonNumericIterations() {
        this.env.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "many");
        assertInvalid(this.policy, "pbe.default",
                new String[] {"\"many\"", "iterations", "pbe.default", "JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "not an integer"});
    }


    public void testIterationsMustBePositive() {
        this.sys.setProperty("jasypt.crypto.pbe.default.iterations", "0");
        assertInvalid(this.policy, "pbe.default",
                new String[] {"iterations", "system property \"jasypt.crypto.pbe.default.iterations\"", "greater than or equal to 1"});
        this.sys.setProperty("jasypt.crypto.pbe.default.iterations", "-5");
        assertInvalid(this.policy, "pbe.default", new String[] {"iterations"});
    }


    public void testSizesMustBeNonNegativeIntegers() {
        this.file.setProperty("jasypt.crypto.digest.default.saltSizeBytes", "-1");
        assertInvalid(this.policy, "digest.default",
                new String[] {"saltSizeBytes", "test file", "greater than or equal to 0"});
        this.file.setProperty("jasypt.crypto.digest.default.saltSizeBytes", "8.5");
        assertInvalid(this.policy, "digest.default", new String[] {"saltSizeBytes", "not an integer"});
        this.file.remove("jasypt.crypto.digest.default.saltSizeBytes");
        this.file.setProperty("jasypt.crypto.pbe.aes256.ivSizeBytes", "abc");
        assertInvalid(this.policy, "pbe.aes256", new String[] {"ivSizeBytes"});
    }


    public void testEmptyAlgorithmRejected() {
        this.sys.setProperty("jasypt.crypto.pbe.default.algorithm", "   ");
        assertInvalid(this.policy, "pbe.default", new String[] {"algorithm", "empty"});
        this.sys.remove("jasypt.crypto.pbe.default.algorithm");
        this.sys.setProperty("jasypt.crypto.random.iv.secureRandomAlgorithm", "");
        assertInvalid(this.policy, "random.iv", new String[] {"secureRandomAlgorithm", "empty"});
    }


    public void testUnknownIvGeneratorRejected() {
        // fixed IV generators can only be set programmatically
        this.sys.setProperty("jasypt.crypto.pbe.aes256.ivGenerator", "fixed");
        assertInvalid(this.policy, "pbe.aes256", new String[] {"ivGenerator", "none", "random"});
    }


    public void testUnknownOutputTypeRejected() {
        this.sys.setProperty("jasypt.crypto.password.strong.outputType", "binary");
        assertInvalid(this.policy, "password.strong", new String[] {"outputType", "base64", "hexadecimal"});
    }


    public void testInvalidLegacyRejected() {
        this.sys.setProperty("jasypt.crypto.pbe.default.legacy", "PBEWithMD5AndDES:lots");
        assertInvalid(this.policy, "pbe.default", new String[] {"legacy", "PBEWithMD5AndDES:lots"});
    }


    public void testUnknownProfile() {
        try {
            this.policy.getProfile("pbe.unknown");
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("pbe.unknown") >= 0);
        }
        try {
            this.policy.getProfile(null);
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            CryptoPolicy.get("nope");
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            CryptoPolicy.getBuiltInProfile("nope");
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }


    // ---------------------------------------------------------------------
    // Legacy list parsing
    // ---------------------------------------------------------------------

    public void testParseLegacyEmpty() {
        assertTrue(CryptoPolicy.parseLegacy(null).isEmpty());
        assertTrue(CryptoPolicy.parseLegacy("").isEmpty());
        assertTrue(CryptoPolicy.parseLegacy("   ").isEmpty());
        assertTrue(CryptoPolicy.parseLegacy(" , ,").isEmpty());
    }


    public void testParseLegacyEntries() {
        final List<AlgorithmProfile.LegacyAlgorithm> legacy =
            CryptoPolicy.parseLegacy(" PBEWithMD5AndDES:1000 ,PBEWithMD5AndTripleDES,, PBEWithSHA1AndDESede : 20 ,");
        assertEquals(3, legacy.size());
        assertEquals("PBEWithMD5AndDES", legacy.get(0).getAlgorithm());
        assertEquals(Integer.valueOf(1000), legacy.get(0).getIterations());
        assertEquals("PBEWithMD5AndTripleDES", legacy.get(1).getAlgorithm());
        assertNull(legacy.get(1).getIterations());
        assertEquals("PBEWithSHA1AndDESede", legacy.get(2).getAlgorithm());
        assertEquals(Integer.valueOf(20), legacy.get(2).getIterations());
        try {
            legacy.clear();
            fail("UnsupportedOperationException expected");
        } catch (UnsupportedOperationException e) {
            // expected
        }
    }


    public void testParseLegacyMalformed() {
        final String[] malformed = {":1000", "MD5:", "MD5:abc", "MD5:0", "MD5:-1", "A,B:x"};
        for (int i = 0; i < malformed.length; i++) {
            try {
                CryptoPolicy.parseLegacy(malformed[i]);
                fail("IllegalArgumentException expected for " + malformed[i]);
            } catch (IllegalArgumentException e) {
                // expected
            }
        }
    }


    public void testEmptyLegacyOverrideGivesEmptyList() {
        this.sys.setProperty("jasypt.crypto.pbe.default.legacy", "");
        assertTrue(this.policy.getProfile("pbe.default").getLegacyAlgorithms().isEmpty());
    }


    // ---------------------------------------------------------------------
    // Format-bound profiles
    // ---------------------------------------------------------------------

    public void testFormatBoundAlgorithmOverrideRejected() {
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.algorithm", "SHA-256");
        assertInvalid(this.policy, "password.rfc2307.ssha",
                new String[] {"format-bound", "algorithm", "SHA-1", "SHA-256", "{SSHA}", "{MD5}"});
    }


    public void testFormatBoundIterationsOverrideRejected() {
        this.env.setProperty("JASYPT_CRYPTO_PASSWORD_RFC2307_MD5_ITERATIONS", "1000");
        assertInvalid(this.policy, "password.rfc2307.md5",
                new String[] {"format-bound", "iterations", "JASYPT_CRYPTO_PASSWORD_RFC2307_MD5_ITERATIONS"});
    }


    public void testFormatBoundSaltSizeOverrideRejected() {
        this.file.setProperty("jasypt.crypto.password.rfc2307.smd5.saltSizeBytes", "16");
        assertInvalid(this.policy, "password.rfc2307.smd5", new String[] {"format-bound", "saltSizeBytes"});
        this.file.setProperty("jasypt.crypto.password.rfc2307.sha.saltSizeBytes", "8");
        assertInvalid(this.policy, "password.rfc2307.sha", new String[] {"format-bound", "saltSizeBytes"});
    }


    public void testFormatBoundOutputTypeOverrideRejected() {
        this.sys.setProperty("jasypt.crypto.password.rfc2307.sha.outputType", "hexadecimal");
        assertInvalid(this.policy, "password.rfc2307.sha", new String[] {"format-bound", "outputType"});
    }


    public void testFormatBoundSameValuesAccepted() {
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.algorithm", "sha-1");
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.iterations", "1");
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.saltSizeBytes", "8");
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.outputType", "BASE64");
        assertEquals(CryptoPolicy.getBuiltInProfile("password.rfc2307.ssha"),
                this.policy.getProfile("password.rfc2307.ssha"));
    }


    public void testFormatBoundNonFormatKeysConfigurable() {
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.secureRandomAlgorithm", "NativePRNG");
        this.sys.setProperty("jasypt.crypto.password.rfc2307.ssha.legacy", "SHA-1:1");
        final AlgorithmProfile profile = this.policy.getProfile("password.rfc2307.ssha");
        assertEquals("NativePRNG", profile.getSecureRandomAlgorithm());
        assertEquals(1, profile.getLegacyAlgorithms().size());
        assertEquals("SHA-1", profile.getAlgorithm());
        assertTrue(profile.isFormatBound());
    }


    public void testNonFormatBoundProfilesAcceptAnyAlgorithm() {
        this.sys.setProperty("jasypt.crypto.password.strong.algorithm", "SHA-512");
        assertEquals("SHA-512", this.policy.getProfile("password.strong").getAlgorithm());
    }


    // ---------------------------------------------------------------------
    // Properties file
    // ---------------------------------------------------------------------

    public void testNoFileOnDefaultClasspath() {
        // Guard: a jasypt-crypto.properties on the test classpath would
        // change the defaults of every other test
        assertNull(CryptoPolicyTest.class.getClassLoader().getResource(CryptoPolicy.CONFIG_RESOURCE_NAME));
        final CryptoPolicy defaultFile = new CryptoPolicy(new CryptoPolicy.PropertiesSource(new Properties()), null);
        assertEquals(CryptoPolicy.getBuiltInProfile("pbe.default"), defaultFile.getProfile("pbe.default"));
    }


    public void testFileFromConfigPathIsLoadedOnceAndCached() throws Exception {
        final File config = new File(getTempDir(), "custom-crypto.properties");
        final Properties content = new Properties();
        content.setProperty("jasypt.crypto.pbe.default.iterations", "4000");
        content.setProperty("jasypt.crypto.random.iv.secureRandomAlgorithm", "NativePRNG");
        writeProperties(config, content);

        final Properties sysprops = new Properties();
        sysprops.setProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, config.getAbsolutePath());
        final Properties envprops = new Properties();
        final CryptoPolicy filePolicy = new CryptoPolicy(
                new CryptoPolicy.PropertiesSource(sysprops), new CryptoPolicy.PropertiesSource(envprops));

        assertEquals(4000, filePolicy.getProfile("pbe.default").getIterations());
        assertEquals("NativePRNG", filePolicy.getProfile("random.iv").getSecureRandomAlgorithm());

        // Higher precedence sources still win over the file
        envprops.setProperty("JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS", "2500");
        assertEquals(2500, filePolicy.getProfile("pbe.default").getIterations());
        sysprops.setProperty("jasypt.crypto.pbe.default.iterations", "2600");
        assertEquals(2600, filePolicy.getProfile("pbe.default").getIterations());
        sysprops.remove("jasypt.crypto.pbe.default.iterations");
        envprops.clear();

        // Cached: changes to the file are not seen by the same instance
        content.setProperty("jasypt.crypto.pbe.default.iterations", "5000");
        writeProperties(config, content);
        assertEquals(4000, filePolicy.getProfile("pbe.default").getIterations());

        // A new instance reads the file again
        final CryptoPolicy newPolicy = new CryptoPolicy(new CryptoPolicy.PropertiesSource(sysprops), null);
        assertEquals(5000, newPolicy.getProfile("pbe.default").getIterations());
    }


    public void testInvalidValueInFileNamesTheFile() throws Exception {
        final File config = new File(getTempDir(), "bad-crypto.properties");
        final Properties content = new Properties();
        content.setProperty("jasypt.crypto.digest.default.iterations", "x");
        writeProperties(config, content);
        final Properties sysprops = new Properties();
        sysprops.setProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, config.getAbsolutePath());
        final CryptoPolicy filePolicy = new CryptoPolicy(new CryptoPolicy.PropertiesSource(sysprops), null);
        assertInvalid(filePolicy, "digest.default",
                new String[] {"iterations", "jasypt.crypto.digest.default.iterations", config.getPath()});
    }


    public void testUnreadableConfigPathFails() throws Exception {
        final File missing = new File(getTempDir(), "does-not-exist.properties");
        final Properties sysprops = new Properties();
        sysprops.setProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, missing.getAbsolutePath());
        final CryptoPolicy filePolicy = new CryptoPolicy(new CryptoPolicy.PropertiesSource(sysprops), null);
        for (int i = 0; i < 2; i++) {
            try {
                filePolicy.getProfile("pbe.default");
                fail("EncryptionInitializationException expected");
            } catch (EncryptionInitializationException e) {
                assertTrue(e.getMessage(), e.getMessage().indexOf(missing.getPath()) >= 0);
                assertTrue(e.getMessage(), e.getMessage().indexOf(CryptoPolicy.SYSTEM_PROPERTY_CONFIG) >= 0);
            }
        }
    }


    public void testConfigPathWinsOverClasspathResource() throws Exception {
        final File root = new File(getTempDir(), "classpath");
        assertTrue(root.mkdirs());
        final Properties classpathContent = new Properties();
        classpathContent.setProperty("jasypt.crypto.pbe.default.iterations", "7000");
        writeProperties(new File(root, CryptoPolicy.CONFIG_RESOURCE_NAME), classpathContent);
        Thread.currentThread().setContextClassLoader(
                new URLClassLoader(new URL[] { root.toURI().toURL() }, CryptoPolicyTest.class.getClassLoader()));

        final File config = new File(getTempDir(), "explicit.properties");
        final Properties explicitContent = new Properties();
        explicitContent.setProperty("jasypt.crypto.pbe.default.iterations", "8000");
        writeProperties(config, explicitContent);

        final Properties sysprops = new Properties();
        sysprops.setProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, config.getAbsolutePath());
        assertEquals(8000, new CryptoPolicy(new CryptoPolicy.PropertiesSource(sysprops), null)
                .getProfile("pbe.default").getIterations());
        assertEquals(7000, new CryptoPolicy(new CryptoPolicy.PropertiesSource(new Properties()), null)
                .getProfile("pbe.default").getIterations());
    }


    public void testFileFromContextClassLoaderResource() throws Exception {
        final File root = new File(getTempDir(), "classpath");
        assertTrue(root.mkdirs());
        final Properties content = new Properties();
        content.setProperty("jasypt.crypto.pbe.strong.iterations", "6000");
        content.setProperty("jasypt.crypto.password.basic.outputType", "hexadecimal");
        writeProperties(new File(root, CryptoPolicy.CONFIG_RESOURCE_NAME), content);
        Thread.currentThread().setContextClassLoader(
                new URLClassLoader(new URL[] { root.toURI().toURL() }, CryptoPolicyTest.class.getClassLoader()));

        final CryptoPolicy classpathPolicy =
            new CryptoPolicy(new CryptoPolicy.PropertiesSource(new Properties()), null);
        assertEquals(6000, classpathPolicy.getProfile("pbe.strong").getIterations());
        assertEquals("hexadecimal", classpathPolicy.getProfile("password.basic").getOutputType());

        // Error messages name the classpath resource
        content.setProperty("jasypt.crypto.pbe.basic.iterations", "x");
        writeProperties(new File(root, CryptoPolicy.CONFIG_RESOURCE_NAME), content);
        final CryptoPolicy badPolicy =
            new CryptoPolicy(new CryptoPolicy.PropertiesSource(new Properties()), null);
        assertInvalid(badPolicy, "pbe.basic", new String[] {"classpath resource jasypt-crypto.properties"});
    }


    // ---------------------------------------------------------------------
    // Default instance and reset
    // ---------------------------------------------------------------------

    public void testStaticGetUsesSystemPropertiesAtCallTime() {
        System.getProperties().remove(SYSPROP_RANDOM_SALT);
        assertEquals("SHA1PRNG", CryptoPolicy.get("random.salt").getSecureRandomAlgorithm());
        System.setProperty(SYSPROP_RANDOM_SALT, "NativePRNG");
        assertEquals("NativePRNG", CryptoPolicy.get("random.salt").getSecureRandomAlgorithm());
        System.getProperties().remove(SYSPROP_RANDOM_SALT);
        assertEquals("SHA1PRNG", CryptoPolicy.get("random.salt").getSecureRandomAlgorithm());
    }


    public void testDefaultInstanceIsSingletonUntilReset() {
        final CryptoPolicy first = CryptoPolicy.getDefault();
        assertSame(first, CryptoPolicy.getDefault());
        CryptoPolicy.reset();
        assertNotSame(first, CryptoPolicy.getDefault());
    }


    public void testResetClearsCachedFile() throws Exception {
        final File config = new File(getTempDir(), "reset-crypto.properties");
        final Properties content = new Properties();
        content.setProperty("jasypt.crypto.pbe.basic.iterations", "1111");
        writeProperties(config, content);
        System.setProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, config.getAbsolutePath());
        CryptoPolicy.reset();

        assertEquals(1111, CryptoPolicy.get("pbe.basic").getIterations());

        content.setProperty("jasypt.crypto.pbe.basic.iterations", "2222");
        writeProperties(config, content);
        // cached
        assertEquals(1111, CryptoPolicy.get("pbe.basic").getIterations());

        CryptoPolicy.reset();
        assertEquals(2222, CryptoPolicy.get("pbe.basic").getIterations());

        System.getProperties().remove(CryptoPolicy.SYSTEM_PROPERTY_CONFIG);
        CryptoPolicy.reset();
        assertEquals(1000, CryptoPolicy.get("pbe.basic").getIterations());
    }


    // ---------------------------------------------------------------------
    // secureRandomAlgorithm of digest/password profiles (random.salt is
    // authoritative for salt generation)
    // ---------------------------------------------------------------------

    private static final class RecordingHandler extends Handler {
        final List<LogRecord> records = new ArrayList<LogRecord>();
        public synchronized void publish(final LogRecord record) {
            this.records.add(record);
        }
        public void flush() {
            // nothing to flush
        }
        public void close() {
            // nothing to close
        }
        synchronized List<LogRecord> warnings() {
            final List<LogRecord> result = new ArrayList<LogRecord>();
            for (int i = 0; i < this.records.size(); i++) {
                final LogRecord r = this.records.get(i);
                if (Level.WARNING.equals(r.getLevel())) {
                    result.add(r);
                }
            }
            return result;
        }
    }


    private static List<LogRecord> captureWarnings(final Runnable action) {
        final Logger logger = Logger.getLogger(CryptoPolicy.class.getName());
        final RecordingHandler handler = new RecordingHandler();
        final Level previousLevel = logger.getLevel();
        logger.addHandler(handler);
        logger.setLevel(Level.ALL);
        try {
            action.run();
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(previousLevel);
        }
        return handler.warnings();
    }


    public void testSecureRandomAlgorithmOnDigestAndPasswordProfilesLogsWarning() {
        final String[] profiles = {
            "digest.default", "password.basic", "password.strong",
            "password.configurable", "password.rfc2307.smd5", "password.rfc2307.ssha"
        };
        for (int i = 0; i < profiles.length; i++) {
            final String profile = profiles[i];
            this.sys.setProperty("jasypt.crypto." + profile + ".secureRandomAlgorithm", "NativePRNG");
            final List<LogRecord> warnings = captureWarnings(new Runnable() {
                public void run() {
                    // value is still accepted and validated: no output change
                    assertEquals("NativePRNG",
                            CryptoPolicyTest.this.policy.getProfile(profile).getSecureRandomAlgorithm());
                }
            });
            assertEquals(profile, 1, warnings.size());
            final String message = warnings.get(0).getMessage();
            assertTrue(message, message.indexOf("\"" + profile + "\"") >= 0);
            assertTrue(message, message.indexOf("NativePRNG") >= 0);
            assertTrue(message, message.indexOf("jasypt.crypto.random.salt.secureRandomAlgorithm") >= 0);
            assertTrue(message, message.indexOf("system property") >= 0);
        }
    }


    public void testSecureRandomAlgorithmWarningIsLoggedOncePerSourceAndValue() {
        this.env.setProperty("JASYPT_CRYPTO_DIGEST_DEFAULT_SECURE_RANDOM_ALGORITHM", "NativePRNG");
        final List<LogRecord> warnings = captureWarnings(new Runnable() {
            public void run() {
                CryptoPolicyTest.this.policy.getProfile("digest.default");
                CryptoPolicyTest.this.policy.getProfile("digest.default");
                CryptoPolicyTest.this.policy.getProfile("digest.default");
                // a different value is a new configuration: warn again
                CryptoPolicyTest.this.env.setProperty(
                        "JASYPT_CRYPTO_DIGEST_DEFAULT_SECURE_RANDOM_ALGORITHM", "SHA1PRNG");
                CryptoPolicyTest.this.policy.getProfile("digest.default");
            }
        });
        assertEquals(2, warnings.size());
    }


    public void testSecureRandomAlgorithmOnRandomAndPbeProfilesDoesNotWarn() {
        this.sys.setProperty("jasypt.crypto.random.salt.secureRandomAlgorithm", "NativePRNG");
        this.sys.setProperty("jasypt.crypto.random.iv.secureRandomAlgorithm", "NativePRNG");
        this.sys.setProperty("jasypt.crypto.pbe.default.secureRandomAlgorithm", "NativePRNG");
        final List<LogRecord> warnings = captureWarnings(new Runnable() {
            public void run() {
                CryptoPolicyTest.this.policy.getProfile("random.salt");
                CryptoPolicyTest.this.policy.getProfile("random.iv");
                CryptoPolicyTest.this.policy.getProfile("pbe.default");
                // not configured on a digest profile: no warning either
                CryptoPolicyTest.this.policy.getProfile("digest.default");
            }
        });
        assertEquals(0, warnings.size());
    }


    // ---------------------------------------------------------------------
    // Legacy entries with an IV generator component
    // ---------------------------------------------------------------------

    public void testParseLegacyIvGenerator() {
        final List<AlgorithmProfile.LegacyAlgorithm> legacy = CryptoPolicy.parseLegacy(
                "A::none, B:1000:random, C:1000, D, E : 20 : RANDOM , F: :None");
        assertEquals(6, legacy.size());
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("A", null, "none"), legacy.get(0));
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("B", Integer.valueOf(1000), "random"), legacy.get(1));
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("C", Integer.valueOf(1000)), legacy.get(2));
        assertNull(legacy.get(2).getIvGenerator());
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("D", null), legacy.get(3));
        assertNull(legacy.get(3).getIvGenerator());
        // Components are trimmed and the IV generator is case-insensitive
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("E", Integer.valueOf(20), "random"), legacy.get(4));
        assertEquals(new AlgorithmProfile.LegacyAlgorithm("F", null, "none"), legacy.get(5));
    }


    public void testParseLegacyIvGeneratorMalformed() {
        final String[] malformed = {
            // invalid IV generator values
            "A:1000:", "A::", "A:1000:fixed", "A::nonee", "A::true", "A:: ",
            // too many components
            "A:1000:none:x", "A:::none", "A:1000:none:", "A::none:random",
            // other components still validated when an IV generator is present
            "::none", ":1000:random", "A:0:none", "A:-1:random", "A:x:none",
            // an empty iteration count only before an IV generator
            "A:", "A: "
        };
        for (int i = 0; i < malformed.length; i++) {
            try {
                CryptoPolicy.parseLegacy("PBEWithMD5AndDES, " + malformed[i]);
                fail("IllegalArgumentException expected for " + malformed[i]);
            } catch (IllegalArgumentException e) {
                assertTrue(e.getMessage(), e.getMessage().indexOf(malformed[i].trim()) >= 0);
            }
        }
    }


    public void testInvalidLegacyIvGeneratorRejectedNamingKeyAndSource() {
        this.sys.setProperty("jasypt.crypto.pbe.default.legacy", "PBEWithMD5AndDES:1000:fixed");
        assertInvalid(this.policy, "pbe.default",
                new String[] {"legacy", "PBEWithMD5AndDES:1000:fixed", "system property \"jasypt.crypto.pbe.default.legacy\"",
                    "none", "random"});
        this.sys.remove("jasypt.crypto.pbe.default.legacy");
        this.env.setProperty("JASYPT_CRYPTO_PBE_BASIC_LEGACY", "PBEWithMD5AndDES:1000:none:x");
        assertInvalid(this.policy, "pbe.basic",
                new String[] {"legacy", "PBEWithMD5AndDES:1000:none:x", "environment variable \"JASYPT_CRYPTO_PBE_BASIC_LEGACY\"",
                    "too many components"});
    }


    public void testLegacyIvGeneratorAcceptedByPbeProfiles() {
        final Iterator<String> names = CryptoPolicy.getProfileNames().iterator();
        int checked = 0;
        while (names.hasNext()) {
            final String name = names.next();
            if (!name.startsWith("pbe.")) {
                continue;
            }
            this.file.setProperty("jasypt.crypto." + name + ".legacy", "PBEWithMD5AndDES::none, X:5:random, Y");
            final List<AlgorithmProfile.LegacyAlgorithm> legacy = this.policy.getProfile(name).getLegacyAlgorithms();
            assertEquals(name, 3, legacy.size());
            assertEquals(name, "none", legacy.get(0).getIvGenerator());
            assertEquals(name, "random", legacy.get(1).getIvGenerator());
            assertNull(name, legacy.get(2).getIvGenerator());
            checked++;
        }
        assertEquals(4, checked);
    }


    public void testLegacyIvGeneratorRejectedByProfilesWithoutIv() {
        final Iterator<String> names = CryptoPolicy.getProfileNames().iterator();
        int checked = 0;
        while (names.hasNext()) {
            final String name = names.next();
            if (!name.startsWith("digest.") && !name.startsWith("password.")) {
                continue;
            }
            final String[] values = {"MD5::none", "SHA-1, MD5:1000:random"};
            for (int i = 0; i < values.length; i++) {
                final Properties source = (i == 0 ? this.sys : this.env);
                final String key = (i == 0 ? "jasypt.crypto." + name + ".legacy"
                        : CryptoPolicy.toEnvironmentVariableName(name, "legacy"));
                source.setProperty(key, values[i]);
                assertInvalid(this.policy, name, new String[] {
                    "legacy", values[i], "IV generator", "\"" + key + "\""
                });
                source.remove(key);
            }
            // Entries without IV generator are still accepted
            this.sys.setProperty("jasypt.crypto." + name + ".legacy", "MD5:1000, SHA-1");
            assertEquals(name, 2, this.policy.getProfile(name).getLegacyAlgorithms().size());
            this.sys.remove("jasypt.crypto." + name + ".legacy");
            checked++;
        }
        assertEquals(9, checked);
    }
}
