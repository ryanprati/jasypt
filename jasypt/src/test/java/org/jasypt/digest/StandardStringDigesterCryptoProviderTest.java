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

import org.jasypt.commons.CommonUtils;
import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.config.SimpleStringDigesterConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;


/**
 * Tests the {@link org.jasypt.crypto.CryptoProvider} routing, the profile
 * selection ({@link StandardStringDigester#setProfile(String)}), the
 * profile-driven default String output type and the legacy matching
 * fallback of {@link StandardStringDigester}.
 */
public class StandardStringDigesterCryptoProviderTest extends DigesterPolicyTestSupport {

    private static final String MESSAGE_STRING = "This is a test message";
    private static final String WRONG_MESSAGE_STRING = "This is another message";
    private static final String PREFIX = "{HASH}";

    private static final String SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_DEFAULT, CryptoPolicy.KEY_OUTPUT_TYPE);
    private static final String SYSPROP_DIGEST_PLAIN_OUTPUT_TYPE =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_DIGEST_PLAIN, CryptoPolicy.KEY_OUTPUT_TYPE);
    private static final String SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PASSWORD_STRONG, CryptoPolicy.KEY_OUTPUT_TYPE);


    protected void setUp() throws Exception {
        super.setUp();
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, null);
        setSystemProperty(SYSPROP_DIGEST_PLAIN_OUTPUT_TYPE, null);
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, null);
    }


    /*
     * Digest bytes of MESSAGE_STRING produced by an explicitly-configured
     * byte digester (SequenceSaltGenerator), for comparison with the String
     * digester output.
     */
    private static byte[] expectedBytes(final String algorithm, final int iterations,
            final int saltSizeBytes) throws Exception {
        return explicitDigester(algorithm, iterations, saltSizeBytes)
                .digest(MESSAGE_STRING.getBytes(StandardStringDigester.MESSAGE_CHARSET));
    }

    private static String base64(final byte[] bytes) throws Exception {
        return new String(new Base64().encode(bytes), StandardStringDigester.DIGEST_CHARSET);
    }

    private static String hex(final byte[] bytes) {
        return CommonUtils.toHexadecimal(bytes);
    }

    private static StandardStringDigester sequenceSalted() {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setSaltGenerator(new SequenceSaltGenerator());
        return digester;
    }



    public void testRoutesThroughInstanceCryptoProvider() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setProviderName("SUN");
        digester.setCryptoProvider(recorder);

        final String digest = digester.digest(MESSAGE_STRING);
        assertTrue(digester.matches(MESSAGE_STRING, digest));
        assertFalse(digester.matches(WRONG_MESSAGE_STRING, digest));

        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[providerName=SUN]");
        // The default salt generator uses the instance crypto provider too
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(0, globalRecorder.getCalls().size());

        // Interoperable with a digester using the default crypto provider
        CryptoProviders.reset();
        assertTrue(new StandardStringDigester().matches(MESSAGE_STRING, digest));
    }


    public void testRoutesThroughConfigCryptoProvider() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setAlgorithm("SHA-1");
        config.setCryptoProvider(configRecorder);

        final StandardStringDigester digester = new StandardStringDigester();
        digester.setConfig(config);
        final String digest = digester.digest(MESSAGE_STRING);
        assertTrue(digester.matches(MESSAGE_STRING, digest));

        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(configRecorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[default]");
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(0, globalRecorder.getCalls().size());

        // The setter wins over the config
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final StandardStringDigester overridden = new StandardStringDigester();
        overridden.setConfig(config);
        overridden.setCryptoProvider(setterRecorder);
        overridden.initialize();
        assertEquals(1, setterRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testRoutesThroughGlobalDefaultCryptoProvider() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final StandardStringDigester digester = new StandardStringDigester();
        // A null setter removes the explicit setting
        digester.setCryptoProvider(new RecordingCryptoProvider());
        digester.setCryptoProvider(null);
        final String digest = digester.digest(MESSAGE_STRING);
        assertTrue(digester.matches(MESSAGE_STRING, digest));
        assertEquals(1, globalRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(globalRecorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[default]");
    }


    public void testBuiltInOutputTypeIsBase64() throws Exception {
        assertEquals(CommonUtils.STRING_OUTPUT_TYPE_BASE64,
                StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE);
        assertEquals(StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE,
                CryptoPolicy.get(CryptoPolicy.PROFILE_DIGEST_DEFAULT).getOutputType());
        final StandardStringDigester digester = sequenceSalted();
        assertEquals(base64(expectedBytes("MD5", 1000, 8)), digester.digest(MESSAGE_STRING));
    }


    public void testOutputTypeFromSystemProperty() throws Exception {
        final StandardStringDigester digester = sequenceSalted();
        // Set after construction, before initialize(): applies
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final String digest = digester.digest(MESSAGE_STRING);
        assertEquals(hex(expectedBytes("MD5", 1000, 8)), digest);
        assertTrue(digester.matches(MESSAGE_STRING, digest));
        assertFalse(digester.matches(WRONG_MESSAGE_STRING, digest));

        // Set after initialization: ignored
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "base64");
        assertEquals(digest, digester.digest(MESSAGE_STRING));

        // Interoperable with an explicitly hexadecimal digester
        final StandardStringDigester explicit = new StandardStringDigester();
        explicit.setStringOutputType("hexadecimal");
        assertTrue(explicit.matches(MESSAGE_STRING, digest));
    }


    public void testConfigOutputTypeWinsOverProfile() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setStringOutputType("base64");
        final StandardStringDigester digester = sequenceSalted();
        digester.setConfig(config);
        assertEquals(base64(expectedBytes("MD5", 1000, 8)), digester.digest(MESSAGE_STRING));

        // A config without output type does not replace the profile's
        final SimpleStringDigesterConfig noOutputType = new SimpleStringDigesterConfig();
        noOutputType.setIterations(Integer.valueOf(3));
        final StandardStringDigester partial = sequenceSalted();
        partial.setConfig(noOutputType);
        assertEquals(hex(expectedBytes("MD5", 3, 8)), partial.digest(MESSAGE_STRING));
    }


    public void testSetterOutputTypeWinsOverConfigAndProfile() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setStringOutputType("hexadecimal");
        final StandardStringDigester digester = sequenceSalted();
        digester.setConfig(config);
        digester.setStringOutputType("base64");
        assertEquals(base64(expectedBytes("MD5", 1000, 8)), digester.digest(MESSAGE_STRING));

        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "base64");
        final StandardStringDigester hexSetter = sequenceSalted();
        hexSetter.setStringOutputType("HEX");
        assertEquals(hex(expectedBytes("MD5", 1000, 8)), hexSetter.digest(MESSAGE_STRING));
    }


    public void testProfileWithoutOutputTypeUsesBuiltInDefault() throws Exception {
        assertNull(CryptoPolicy.get(CryptoPolicy.PROFILE_DIGEST_PLAIN).getOutputType());
        // digest.plain does not read the outputType key, and does not use
        // the digest.default one either
        setSystemProperty(SYSPROP_DIGEST_PLAIN_OUTPUT_TYPE, "hexadecimal");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final StandardStringDigester digester = sequenceSalted();
        digester.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN);
        assertEquals(base64(expectedBytes("MD5", 1, 0)), digester.digest(MESSAGE_STRING));
    }


    public void testSetProfileSelectsProfileDefaults() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardStringDigester digester = sequenceSalted();
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        digester.setCryptoProvider(recorder);
        final String digest = digester.digest(MESSAGE_STRING);
        assertEquals(base64(expectedBytes("SHA-256", 100000, 16)), digest);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-256", "ProviderRef[default]");
        assertTrue(digester.matches(MESSAGE_STRING, digest));

        // The output type comes from the selected profile, not digest.default
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, "hexadecimal");
        final StandardStringDigester hexStrong = sequenceSalted();
        hexStrong.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        assertEquals(hex(expectedBytes("SHA-256", 100000, 16)), hexStrong.digest(MESSAGE_STRING));
        assertEquals(base64(expectedBytes("MD5", 1000, 8)), sequenceSalted().digest(MESSAGE_STRING));
    }


    public void testProfileIsResolvedForBothByteAndStringDefaults() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-1");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final StandardStringDigester digester = sequenceSalted();
        digester.initialize();
        assertTrue(digester.isInitialized());
        // Changes after initialize() are ignored by both the byte defaults
        // and the String output type
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "base64");
        assertEquals(hex(expectedBytes("SHA-1", 1000, 8)), digester.digest(MESSAGE_STRING));
    }


    public void testSetProfileValidation() throws Exception {
        final StandardStringDigester digester = new StandardStringDigester();
        assertSetProfileRejected(digester, null);
        assertSetProfileRejected(digester, "");
        assertSetProfileRejected(digester, "digest.nonexisting");
        assertSetProfileRejected(digester, CryptoPolicy.PROFILE_PBE_DEFAULT);
        assertSetProfileRejected(digester, CryptoPolicy.PROFILE_RANDOM_SALT);
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC);
        digester.setProfile(CryptoPolicy.PROFILE_DIGEST_DEFAULT);
    }


    public void testSettersAfterInitializationFail() throws Exception {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.digest(MESSAGE_STRING);
        try {
            digester.setCryptoProvider(new RecordingCryptoProvider());
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
        try {
            digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
    }


    public void testClonesKeepResolvedOutputTypeProfileAndProvider() throws Exception {
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, "hexadecimal");
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardStringDigester digester = sequenceSalted();
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        digester.setCryptoProvider(recorder);
        final StandardStringDigester clone = digester.cloneDigester();

        // Policy changes after the original was initialized do not affect the clone
        setSystemProperty(SYSPROP_PASSWORD_STRONG_OUTPUT_TYPE, "base64");
        final String expected = hex(expectedBytes("SHA-256", 100000, 16));
        assertEquals(expected, digester.digest(MESSAGE_STRING));
        assertEquals(expected, clone.digest(MESSAGE_STRING));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-256", "ProviderRef[default]");
    }


    public void testLegacyFallbackBase64() throws Exception {
        final StandardStringDigester before = new StandardStringDigester();
        before.setPrefix(PREFIX);
        final String oldDigest = before.digest(MESSAGE_STRING);

        rotateToSha256WithLegacyMd5();
        assertLegacyFallback(oldDigest, null, false);
    }


    public void testLegacyFallbackHexadecimal() throws Exception {
        // Old digests in hexadecimal through the profile output type...
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, "hexadecimal");
        final StandardStringDigester before = new StandardStringDigester();
        before.setPrefix(PREFIX);
        final String oldDigest = before.digest(MESSAGE_STRING);
        assertTrue(oldDigest.substring(PREFIX.length()).matches("[0-9A-F]+"));

        // ... matched by a profile-hexadecimal and by an explicitly
        // hexadecimal rotated digester
        rotateToSha256WithLegacyMd5();
        assertLegacyFallback(oldDigest, null, true);
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_OUTPUT_TYPE, null);
        assertLegacyFallback(oldDigest, "hexadecimal", true);
    }


    private void rotateToSha256WithLegacyMd5() {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_LEGACY, "MD5");
    }


    private static void assertLegacyFallback(final String oldDigest,
            final String stringOutputType, final boolean expectHex) {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardStringDigester after = new StandardStringDigester();
        after.setPrefix(PREFIX);
        after.setCryptoProvider(recorder);
        if (stringOutputType != null) {
            after.setStringOutputType(stringOutputType);
        }
        assertTrue(after.matches(MESSAGE_STRING, oldDigest));
        // The legacy digester was obtained through the same crypto provider
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertEquals("SHA-256", recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST).get(0).getAlgorithm());
        assertEquals("MD5", recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST).get(1).getAlgorithm());

        // Wrong message against an old digest: the primary's exception
        try {
            after.matches(WRONG_MESSAGE_STRING, oldDigest);
            fail();
        } catch (final EncryptionOperationNotPossibleException e) {
            // expected
        }
        // The prefix is still required
        try {
            after.matches(MESSAGE_STRING, oldDigest.substring(PREFIX.length()));
            fail();
        } catch (final EncryptionOperationNotPossibleException e) {
            // expected
        }

        // digest() uses the primary (SHA-256: 8 + 32 bytes) configuration
        final String newDigest = after.digest(MESSAGE_STRING);
        assertTrue(newDigest.startsWith(PREFIX));
        final String encoded = newDigest.substring(PREFIX.length());
        if (expectHex) {
            assertTrue(encoded.matches("[0-9A-F]{80}"));
        } else {
            // 40 bytes in base64
            assertEquals(56, encoded.length());
        }
        assertTrue(after.matches(MESSAGE_STRING, newDigest));
        assertFalse(after.matches(WRONG_MESSAGE_STRING, newDigest));
    }


    private static void assertSetProfileRejected(final StandardStringDigester digester,
            final String profileName) {
        try {
            digester.setProfile(profileName);
            fail(profileName);
        } catch (final IllegalArgumentException e) {
            // expected
        }
    }

}
