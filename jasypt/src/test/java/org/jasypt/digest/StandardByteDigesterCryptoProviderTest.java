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

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.util.Arrays;
import java.util.Properties;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.config.SimpleDigesterConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.salt.RandomSaltGenerator;


/**
 * Tests the {@link org.jasypt.crypto.CryptoProvider} routing, the
 * per-instance / config crypto provider precedence and the profile defaults
 * ({@link StandardByteDigester#setProfile(String)}) of
 * {@link StandardByteDigester}.
 */
public class StandardByteDigesterCryptoProviderTest extends DigesterPolicyTestSupport {

    private static final int MD5_LENGTH = 16;


    public void testRoutesThroughInstanceCryptoProvider() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setCryptoProvider(recorder);

        final byte[] digest = digester.digest(MESSAGE);
        assertTrue(digester.matches(MESSAGE, digest));

        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[default]");
        // The default RandomSaltGenerator created by the digester uses the
        // instance crypto provider too, and the global default is untouched.
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(0, globalRecorder.getCalls().size());

        // Interoperable with a digester using the default crypto provider
        CryptoProviders.reset();
        assertTrue(new StandardByteDigester().matches(MESSAGE, digest));
    }


    public void testConfigCryptoProviderUsedWhenNoSetter() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setCryptoProvider(configRecorder);

        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        digester.initialize();
        assertCallsUse(configRecorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[default]");
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(0, globalRecorder.getCalls().size());
    }


    public void testGlobalDefaultCryptoProviderUsedWhenNothingSet() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        // A plain config (no crypto provider) does not change anything
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setAlgorithm("SHA-1");
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        final byte[] digest = digester.digest(MESSAGE);
        assertTrue(digester.matches(MESSAGE, digest));
        assertEquals(1, globalRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(globalRecorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[default]");
    }


    public void testSetterCryptoProviderWinsOverConfig() throws Exception {
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setCryptoProvider(configRecorder);

        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        digester.setCryptoProvider(setterRecorder);
        digester.initialize();
        assertEquals(0, configRecorder.getCalls().size());
        assertEquals(1, setterRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testNullSetterRevertsToConfigThenGlobalDefault() throws Exception {
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setCryptoProvider(configRecorder);

        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        digester.setCryptoProvider(setterRecorder);
        digester.setCryptoProvider(null);
        digester.initialize();
        assertEquals(0, setterRecorder.getCalls().size());
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));

        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        final StandardByteDigester digester2 = new StandardByteDigester();
        digester2.setCryptoProvider(setterRecorder);
        digester2.setCryptoProvider(null);
        digester2.initialize();
        assertEquals(0, setterRecorder.getCalls().size());
        assertEquals(1, globalRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testProviderNameAndProviderArePassedAsProviderRef() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester byName = new StandardByteDigester();
        byName.setProviderName("SUN");
        byName.setCryptoProvider(recorder);
        byName.initialize();
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[providerName=SUN]");

        // A provider object wins over a provider name
        final RecordingCryptoProvider recorder2 = new RecordingCryptoProvider();
        final StandardByteDigester byProvider = new StandardByteDigester();
        byProvider.setProviderName("NonExistingProviderName");
        byProvider.setProvider(Security.getProvider("SUN"));
        byProvider.setCryptoProvider(recorder2);
        byProvider.initialize();
        assertCallsUse(recorder2.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                StandardByteDigester.DEFAULT_ALGORITHM, "ProviderRef[provider=SUN]");

        // Provider settings coming from the config object are passed too
        final RecordingCryptoProvider recorder3 = new RecordingCryptoProvider();
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setProviderName("SUN");
        config.setAlgorithm("SHA-256");
        config.setCryptoProvider(recorder3);
        final StandardByteDigester byConfig = new StandardByteDigester();
        byConfig.setConfig(config);
        byConfig.initialize();
        assertCallsUse(recorder3.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-256", "ProviderRef[providerName=SUN]");
    }


    public void testUserSaltGeneratorIsNotTouched() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setSaltGenerator(new SequenceSaltGenerator());
        digester.setCryptoProvider(recorder);
        digester.digest(MESSAGE);
        assertEquals(0, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
    }


    public void testDefaultOutputsEqualExplicitMd5Configuration() throws Exception {
        final StandardByteDigester defaults = new StandardByteDigester();
        defaults.setSaltGenerator(new SequenceSaltGenerator());
        final byte[] digest = defaults.digest(MESSAGE);
        assertEquals(StandardByteDigester.DEFAULT_SALT_SIZE_BYTES + MD5_LENGTH, digest.length);
        assertTrue(Arrays.equals(
                explicitDigester("MD5", 1000, 8).digest(MESSAGE), digest));
        assertTrue(Arrays.equals(
                explicitDigester(
                        StandardByteDigester.DEFAULT_ALGORITHM,
                        StandardByteDigester.DEFAULT_ITERATIONS,
                        StandardByteDigester.DEFAULT_SALT_SIZE_BYTES).digest(MESSAGE), 
                digest));
        // Default random salts are still compatible with the explicit configuration
        final byte[] randomSalted = new StandardByteDigester().digest(MESSAGE);
        final StandardByteDigester explicit = new StandardByteDigester();
        explicit.setAlgorithm("MD5");
        explicit.setIterations(1000);
        explicit.setSaltSizeBytes(8);
        explicit.setSaltGenerator(new RandomSaltGenerator());
        assertTrue(explicit.matches(MESSAGE, randomSalted));
    }


    public void testSystemPropertiesOverrideBuiltInDefaults() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setSaltGenerator(new SequenceSaltGenerator());
        digester.setCryptoProvider(recorder);
        // Set after construction, before initialize(): applies
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-1");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ITERATIONS, "5");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES, "4");
        final byte[] digest = digester.digest(MESSAGE);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-1", "ProviderRef[default]");
        assertTrue(Arrays.equals(explicitDigester("SHA-1", 5, 4).digest(MESSAGE), digest));

        // Set after initialization: ignored
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
        assertTrue(Arrays.equals(digest, digester.digest(MESSAGE)));
    }


    public void testZeroSaltSizeFromProfileDisablesSalt() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES, "0");
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setSaltGenerator(new SequenceSaltGenerator());
        final byte[] digest = digester.digest(MESSAGE);
        assertEquals(MD5_LENGTH, digest.length);
        assertTrue(Arrays.equals(explicitDigester("MD5", 1000, 0).digest(MESSAGE), digest));
        assertTrue(digester.matches(MESSAGE, digest));
    }


    public void testConfigWinsOverSystemProperties() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-1");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ITERATIONS, "5");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES, "4");

        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setAlgorithm("SHA-256");
        config.setIterations(Integer.valueOf(3));
        config.setSaltSizeBytes(Integer.valueOf(2));
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        digester.setSaltGenerator(new SequenceSaltGenerator());
        assertTrue(Arrays.equals(
                explicitDigester("SHA-256", 3, 2).digest(MESSAGE), digester.digest(MESSAGE)));

        // A config value only replaces the profile for that value
        final SimpleDigesterConfig partialConfig = new SimpleDigesterConfig();
        partialConfig.setAlgorithm("SHA-256");
        final StandardByteDigester partial = new StandardByteDigester();
        partial.setConfig(partialConfig);
        partial.setSaltGenerator(new SequenceSaltGenerator());
        assertTrue(Arrays.equals(
                explicitDigester("SHA-256", 5, 4).digest(MESSAGE), partial.digest(MESSAGE)));
    }


    public void testSetterWinsOverConfigAndSystemProperties() throws Exception {
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-1");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ITERATIONS, "5");
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES, "4");

        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setAlgorithm("SHA-256");
        config.setIterations(Integer.valueOf(3));
        config.setSaltSizeBytes(Integer.valueOf(2));

        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setConfig(config);
        digester.setAlgorithm("MD5");
        digester.setIterations(2);
        digester.setSaltSizeBytes(6);
        digester.setSaltGenerator(new SequenceSaltGenerator());
        digester.setCryptoProvider(recorder);
        assertTrue(Arrays.equals(
                explicitDigester("MD5", 2, 6).digest(MESSAGE), digester.digest(MESSAGE)));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "MD5", "ProviderRef[default]");
    }


    public void testSystemPropertiesWinOverPropertiesFile() throws Exception {
        final File file = File.createTempFile("jasypt-crypto-digest", ".properties");
        file.deleteOnExit();
        try {
            final Properties properties = new Properties();
            properties.setProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "SHA-256");
            properties.setProperty(SYSPROP_DIGEST_DEFAULT_ITERATIONS, "7");
            properties.setProperty(SYSPROP_DIGEST_DEFAULT_SALT_SIZE_BYTES, "3");
            final OutputStream out = new FileOutputStream(file);
            try {
                properties.store(out, null);
            } finally {
                out.close();
            }
            setSystemProperty(CryptoPolicy.SYSTEM_PROPERTY_CONFIG, file.getAbsolutePath());
            CryptoPolicy.reset();

            // File > built-in
            final StandardByteDigester fromFile = new StandardByteDigester();
            fromFile.setSaltGenerator(new SequenceSaltGenerator());
            assertTrue(Arrays.equals(
                    explicitDigester("SHA-256", 7, 3).digest(MESSAGE), fromFile.digest(MESSAGE)));

            // System property > file (for that key only)
            setSystemProperty(SYSPROP_DIGEST_DEFAULT_ITERATIONS, "2");
            final StandardByteDigester fromSysprop = new StandardByteDigester();
            fromSysprop.setSaltGenerator(new SequenceSaltGenerator());
            assertTrue(Arrays.equals(
                    explicitDigester("SHA-256", 2, 3).digest(MESSAGE), fromSysprop.digest(MESSAGE)));
        } finally {
            CryptoPolicy.reset();
            file.delete();
        }
    }


    public void testSetProfileSelectsProfileDefaults() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_STRONG);
        digester.setSaltGenerator(new SequenceSaltGenerator());
        digester.setCryptoProvider(recorder);
        final byte[] digest = digester.digest(MESSAGE);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "SHA-256", "ProviderRef[default]");
        assertTrue(Arrays.equals(
                explicitDigester("SHA-256", 100000, 16).digest(MESSAGE), digest));

        final StandardByteDigester plain = new StandardByteDigester();
        plain.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN);
        plain.setSaltGenerator(new SequenceSaltGenerator());
        assertTrue(Arrays.equals(
                explicitDigester("MD5", 1, 0).digest(MESSAGE), plain.digest(MESSAGE)));
    }


    public void testResolvedProfileAccessor() throws Exception {
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN);
        assertNull(digester.getResolvedProfile());
        digester.initialize();
        assertEquals(CryptoPolicy.PROFILE_DIGEST_PLAIN, digester.getResolvedProfile().getName());
        assertEquals(CryptoPolicy.get(CryptoPolicy.PROFILE_DIGEST_PLAIN), digester.getResolvedProfile());
    }


    public void testSetProfileValidation() throws Exception {
        final StandardByteDigester digester = new StandardByteDigester();
        assertSetProfileRejected(digester, null);
        assertSetProfileRejected(digester, "");
        assertSetProfileRejected(digester, "digest.nonexisting");
        assertSetProfileRejected(digester, CryptoPolicy.PROFILE_PBE_DEFAULT);
        assertSetProfileRejected(digester, CryptoPolicy.PROFILE_PBE_STRONG);
        assertSetProfileRejected(digester, CryptoPolicy.PROFILE_RANDOM_SALT);
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_BASIC);
        digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_RFC2307_SSHA);
        digester.setProfile(CryptoPolicy.PROFILE_DIGEST_DEFAULT);
    }


    public void testSettersAfterInitializationFail() throws Exception {
        final StandardByteDigester digester = new StandardByteDigester();
        digester.initialize();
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


    public void testExceptionTranslationUnchanged() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester unknownAlgorithm = new StandardByteDigester();
        unknownAlgorithm.setAlgorithm("NON-EXISTING-ALGORITHM");
        unknownAlgorithm.setCryptoProvider(recorder);
        assertInitializationFailsWith(unknownAlgorithm, NoSuchAlgorithmException.class);
        // The request did go through the crypto provider
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "NON-EXISTING-ALGORITHM", "ProviderRef[default]");

        final StandardByteDigester unknownProvider = new StandardByteDigester();
        unknownProvider.setProviderName("NonExistingProviderName");
        assertInitializationFailsWith(unknownProvider, NoSuchProviderException.class);

        // Same translation for an algorithm coming from the profile
        setSystemProperty(SYSPROP_DIGEST_DEFAULT_ALGORITHM, "NON-EXISTING-ALGORITHM");
        assertInitializationFailsWith(new StandardByteDigester(), NoSuchAlgorithmException.class);
    }


    public void testClonesGetResolvedCryptoProviderAndProfile() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);

        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardByteDigester digester = new StandardByteDigester();
        digester.setProfile(CryptoPolicy.PROFILE_DIGEST_PLAIN);
        digester.setCryptoProvider(recorder);
        final StandardByteDigester clone = digester.cloneDigester();
        assertTrue(digester.isInitialized());
        assertFalse(clone.isInitialized());

        final byte[] digest = clone.digest(MESSAGE);
        assertTrue(digester.matches(MESSAGE, digest));
        assertTrue(Arrays.equals(digest, digester.digest(MESSAGE)));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST),
                "MD5", "ProviderRef[default]");
        assertEquals(CryptoPolicy.PROFILE_DIGEST_PLAIN, clone.getResolvedProfile().getName());
        assertEquals(0, globalRecorder.getCalls().size());

        // Clones of a config-provided crypto provider get that instance
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setCryptoProvider(configRecorder);
        final StandardByteDigester configured = new StandardByteDigester();
        configured.setConfig(config);
        configured.cloneDigester().initialize();
        assertEquals(2, configRecorder.countCalls(RecordingCryptoProvider.GET_MESSAGE_DIGEST));
        assertEquals(0, globalRecorder.getCalls().size());
    }


    private static void assertSetProfileRejected(
            final StandardByteDigester digester, final String profileName) {
        try {
            digester.setProfile(profileName);
            fail("Profile should have been rejected: " + profileName);
        } catch (final IllegalArgumentException e) {
            // expected
        }
    }


    private static void assertInitializationFailsWith(
            final StandardByteDigester digester, final Class<?> causeClass) {
        try {
            digester.initialize();
            fail();
        } catch (final EncryptionInitializationException e) {
            assertNotNull(e.getCause());
            assertTrue(e.getCause().toString(), causeClass.isInstance(e.getCause()));
            assertFalse(digester.isInitialized());
        }
    }

}
