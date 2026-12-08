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
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.DigesterPolicyTestSupport;


/**
 * {@link BasicPasswordEncryptor} and {@link StrongPasswordEncryptor} take
 * their configuration from the <tt>password.basic</tt> and
 * <tt>password.strong</tt> profiles: without overrides the golden hashes
 * still match and new hashes have the built-in configuration; system
 * property overrides (algorithm, iterations, salt size, output type) apply
 * to instances created afterwards. Hashes are checked with explicitly
 * configured {@link org.jasypt.digest.StandardStringDigester}s.
 */
public class PasswordEncryptorPolicyTest extends DigesterPolicyTestSupport {

    private static final String PASSWORD = "jasypt";
    private static final String BASE64 = "base64";
    private static final String HEXADECIMAL = "hexadecimal";


    protected void setUp() throws Exception {
        super.setUp();
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_BASIC);
        clearProfileSystemProperties(CryptoPolicy.PROFILE_PASSWORD_STRONG);
    }


    private static String sysprop(final String profile, final String key) {
        return CryptoPolicy.toSystemPropertyName(profile, key);
    }


    public void testBuiltInDefaultsStillMatchGoldenHashes() throws Exception {
        assertGoldenPasswordVectors("BasicPasswordEncryptor", new BasicPasswordEncryptor());
        assertGoldenPasswordVectors("StrongPasswordEncryptor", new StrongPasswordEncryptor());
    }


    public void testBuiltInDefaultsProduceBuiltInConfiguration() throws Exception {
        assertHashVerifiedOnlyBy("Basic built-in", PASSWORD,
                new BasicPasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1, 8, BASE64));
        assertHashVerifiedOnlyBy("Strong built-in", PASSWORD,
                new StrongPasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("SHA-256", 100000, 16, BASE64),
                explicitStringDigester("SHA-256", 1000, 16, BASE64));
    }


    public void testStrongIterationsOverride() throws Exception {
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ITERATIONS), "1000");
        final StrongPasswordEncryptor encryptor = new StrongPasswordEncryptor();
        final String hash = encryptor.encryptPassword(PASSWORD);
        assertHashVerifiedOnlyBy("password.strong.iterations=1000", PASSWORD, hash,
                explicitStringDigester("SHA-256", 1000, 16, BASE64),
                explicitStringDigester("SHA-256", 100000, 16, BASE64));
        assertTrue(encryptor.checkPassword(PASSWORD, hash));
    }


    public void testBasicAlgorithmOverride() throws Exception {
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_BASIC, CryptoPolicy.KEY_ALGORITHM), "SHA-1");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recorder);
        final String hash = new BasicPasswordEncryptor().encryptPassword(PASSWORD);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[default]");
        CryptoProviders.reset();
        assertHashVerifiedOnlyBy("password.basic.algorithm=SHA-1", PASSWORD, hash,
                explicitStringDigester("SHA-1", 1000, 8, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testStrongAlgorithmOverride() throws Exception {
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ALGORITHM), "SHA-512");
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ITERATIONS), "1000");
        assertHashVerifiedOnlyBy("password.strong.algorithm=SHA-512", PASSWORD,
                new StrongPasswordEncryptor().encryptPassword(PASSWORD),
                explicitStringDigester("SHA-512", 1000, 16, BASE64),
                explicitStringDigester("SHA-256", 1000, 16, BASE64));
    }


    public void testSaltSizeOverride() throws Exception {
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_BASIC, CryptoPolicy.KEY_SALT_SIZE_BYTES), "16");
        final String hash = new BasicPasswordEncryptor().encryptPassword(PASSWORD);
        // 16 bytes of salt + 16 bytes of MD5, Base64-encoded
        assertEquals(44, hash.length());
        assertHashVerifiedOnlyBy("password.basic.saltSizeBytes=16", PASSWORD, hash,
                explicitStringDigester("MD5", 1000, 16, BASE64),
                explicitStringDigester("MD5", 1000, 8, BASE64));
    }


    public void testOutputTypeOverrideToHexadecimal() throws Exception {
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_BASIC, CryptoPolicy.KEY_OUTPUT_TYPE), HEXADECIMAL);
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_OUTPUT_TYPE), HEXADECIMAL);
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_ITERATIONS), "1000");

        final BasicPasswordEncryptor basic = new BasicPasswordEncryptor();
        final String basicHash = basic.encryptPassword(PASSWORD);
        // (8 bytes of salt + 16 bytes of MD5) in hexadecimal
        assertTrue(basicHash, basicHash.matches("[0-9A-F]{48}"));
        assertTrue(basic.checkPassword(PASSWORD, basicHash));
        assertTrue(explicitStringDigester("MD5", 1000, 8, HEXADECIMAL).matches(PASSWORD, basicHash));

        final StrongPasswordEncryptor strong = new StrongPasswordEncryptor();
        final String strongHash = strong.encryptPassword(PASSWORD);
        // (16 bytes of salt + 32 bytes of SHA-256) in hexadecimal
        assertTrue(strongHash, strongHash.matches("[0-9A-F]{96}"));
        assertTrue(strong.checkPassword(PASSWORD, strongHash));
        assertTrue(explicitStringDigester("SHA-256", 1000, 16, HEXADECIMAL).matches(PASSWORD, strongHash));
    }


    public void testSyspropSetAfterConstructionIsIgnored() throws Exception {
        // Both classes initialize their digester in the constructor
        final BasicPasswordEncryptor encryptor = new BasicPasswordEncryptor();
        setSystemProperty(sysprop(CryptoPolicy.PROFILE_PASSWORD_BASIC, CryptoPolicy.KEY_ALGORITHM), "SHA-1");
        assertHashVerifiedOnlyBy("sysprop after construction", PASSWORD,
                encryptor.encryptPassword(PASSWORD),
                explicitStringDigester("MD5", 1000, 8, BASE64),
                explicitStringDigester("SHA-1", 1000, 8, BASE64));
    }

}
