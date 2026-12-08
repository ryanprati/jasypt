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
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.SimplePBEConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.iv.NoIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * Tests the {@link org.jasypt.crypto.CryptoProvider} routing, the
 * per-instance / config crypto provider precedence and the profile defaults
 * ({@link StandardPBEByteEncryptor#setProfile(String)}) of
 * {@link StandardPBEByteEncryptor}.
 */
public class StandardPBEByteEncryptorCryptoProviderTest extends TestCase {

    private static final String PASSWORD = "A password";
    private static final byte[] MESSAGE = "This is a test message".getBytes();

    private static final String SYSPROP_PBE_DEFAULT_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_PBE_DEFAULT_ITERATIONS =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_ITERATIONS);

    private static final String[] SYSPROPS = {
        SYSPROP_PBE_DEFAULT_ALGORITHM,
        SYSPROP_PBE_DEFAULT_ITERATIONS,
        CryptoProviders.SYSTEM_PROPERTY_PROVIDER
    };

    private final Map<String,String> savedSysprops = new HashMap<String,String>();


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < SYSPROPS.length; i++) {
            this.savedSysprops.put(SYSPROPS[i], System.getProperty(SYSPROPS[i]));
            System.clearProperty(SYSPROPS[i]);
        }
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        final Iterator<Map.Entry<String,String>> iter = this.savedSysprops.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<String,String> entry = iter.next();
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        this.savedSysprops.clear();
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    public void testRoutesThroughInstanceCryptoProvider() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setCryptoProvider(recorder);

        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertTrue(Arrays.equals(MESSAGE, encryptor.decrypt(encrypted)));

        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));
        // The default RandomSaltGenerator created by the encryptor uses the
        // instance crypto provider too.
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                StandardPBEByteEncryptor.DEFAULT_ALGORITHM, "ProviderRef[default]");

        // Interoperable with an encryptor using the default crypto provider
        final StandardPBEByteEncryptor plain = new StandardPBEByteEncryptor();
        plain.setPassword(PASSWORD);
        assertTrue(Arrays.equals(MESSAGE, plain.decrypt(encrypted)));
    }


    public void testProviderNameAndProviderArePassedAsProviderRef() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setProviderName("SunJCE");
        encryptor.setCryptoProvider(recorder);
        encryptor.initialize();
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY),
                StandardPBEByteEncryptor.DEFAULT_ALGORITHM, "ProviderRef[providerName=SunJCE]");
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                StandardPBEByteEncryptor.DEFAULT_ALGORITHM, "ProviderRef[providerName=SunJCE]");

        final RecordingCryptoProvider recorder2 = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor2 = new StandardPBEByteEncryptor();
        encryptor2.setPassword(PASSWORD);
        encryptor2.setProviderName("NonExistingProviderName");
        encryptor2.setProvider(java.security.Security.getProvider("SunJCE"));
        encryptor2.setCryptoProvider(recorder2);
        encryptor2.initialize();
        assertCallsUse(recorder2.getCalls(RecordingCryptoProvider.GET_CIPHER),
                StandardPBEByteEncryptor.DEFAULT_ALGORITHM, "ProviderRef[provider=SunJCE]");
    }


    public void testFixedSaltPathRoutesParameterSpecAndKeepsOutput() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        encryptor.setCryptoProvider(recorder);
        encryptor.initialize();
        // Fixed salt + no IV: the parameter spec is built once, at initialize()
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));
        // A user-supplied salt generator is never touched
        assertEquals(0, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertTrue(Arrays.equals(MESSAGE, encryptor.decrypt(encrypted)));
        assertEquals(1, recorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));

        final StandardPBEByteEncryptor plain = new StandardPBEByteEncryptor();
        plain.setPassword(PASSWORD);
        plain.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        assertTrue(Arrays.equals(encrypted, plain.encrypt(MESSAGE)));
    }


    public void testConfigCryptoProviderUsedWhenNoSetter() throws Exception {
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setCryptoProvider(configRecorder);

        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setConfig(config);
        encryptor.initialize();
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(2, configRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
        assertEquals(1, configRecorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
    }


    public void testSetterCryptoProviderWinsOverConfig() throws Exception {
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setCryptoProvider(configRecorder);

        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setConfig(config);
        encryptor.setCryptoProvider(setterRecorder);
        encryptor.initialize();
        assertEquals(0, configRecorder.getCalls().size());
        assertEquals(2, setterRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    public void testNullSetterRevertsToConfigThenGlobalDefault() throws Exception {
        final RecordingCryptoProvider configRecorder = new RecordingCryptoProvider();
        final RecordingCryptoProvider setterRecorder = new RecordingCryptoProvider();
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setCryptoProvider(configRecorder);

        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setConfig(config);
        encryptor.setCryptoProvider(setterRecorder);
        encryptor.setCryptoProvider(null);
        encryptor.initialize();
        assertEquals(0, setterRecorder.getCalls().size());
        assertEquals(2, configRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));

        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        final StandardPBEByteEncryptor encryptor2 = new StandardPBEByteEncryptor();
        encryptor2.setPassword(PASSWORD);
        encryptor2.setCryptoProvider(setterRecorder);
        encryptor2.setCryptoProvider(null);
        encryptor2.initialize();
        assertEquals(0, setterRecorder.getCalls().size());
        assertEquals(2, globalRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    public void testGlobalDefaultCryptoProviderUsedWhenNothingSet() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        // A plain config (no crypto provider) does not change anything
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setConfig(config);
        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertTrue(Arrays.equals(MESSAGE, encryptor.decrypt(encrypted)));
        assertEquals(1, globalRecorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(2, globalRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
        assertEquals(2, globalRecorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));
    }


    public void testSetCryptoProviderAfterInitializationFails() throws Exception {
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.initialize();
        try {
            encryptor.setCryptoProvider(new RecordingCryptoProvider());
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
        try {
            encryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
            fail();
        } catch (final AlreadyInitializedException e) {
            // expected
        }
    }


    public void testSetProfileValidation() throws Exception {
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        assertSetProfileRejected(encryptor, null);
        assertSetProfileRejected(encryptor, "");
        assertSetProfileRejected(encryptor, "pbe.nonexisting");
        assertSetProfileRejected(encryptor, CryptoPolicy.PROFILE_DIGEST_DEFAULT);
        assertSetProfileRejected(encryptor, CryptoPolicy.PROFILE_RANDOM_SALT);
        encryptor.setProfile(CryptoPolicy.PROFILE_PBE_BASIC);
        encryptor.setProfile(CryptoPolicy.PROFILE_PBE_DEFAULT);
    }


    public void testProfileDefaultsResolvedAtInitialize() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setCryptoProvider(recorder);
        // Set after construction, before initialize(): applies
        System.setProperty(SYSPROP_PBE_DEFAULT_ALGORITHM, "PBEWithMD5AndTripleDES");
        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                "PBEWithMD5AndTripleDES", "ProviderRef[default]");

        final StandardPBEByteEncryptor explicit = new StandardPBEByteEncryptor();
        explicit.setPassword(PASSWORD);
        explicit.setAlgorithm("PBEWithMD5AndTripleDES");
        System.clearProperty(SYSPROP_PBE_DEFAULT_ALGORITHM);
        assertTrue(Arrays.equals(MESSAGE, explicit.decrypt(encrypted)));
    }


    public void testSetterAndConfigWinOverProfile() throws Exception {
        System.setProperty(SYSPROP_PBE_DEFAULT_ALGORITHM, "PBEWithMD5AndTripleDES");
        System.setProperty(SYSPROP_PBE_DEFAULT_ITERATIONS, "5");

        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor bySetter = new StandardPBEByteEncryptor();
        bySetter.setPassword(PASSWORD);
        bySetter.setAlgorithm("PBEWithMD5AndDES");
        bySetter.setKeyObtentionIterations(1000);
        bySetter.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        bySetter.setCryptoProvider(recorder);
        final byte[] encrypted = bySetter.encrypt(MESSAGE);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                "PBEWithMD5AndDES", "ProviderRef[default]");

        final RecordingCryptoProvider recorder2 = new RecordingCryptoProvider();
        final SimplePBEConfig config = new SimplePBEConfig();
        config.setPassword(PASSWORD);
        config.setAlgorithm("PBEWithMD5AndDES");
        config.setKeyObtentionIterations(Integer.valueOf(1000));
        config.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        config.setCryptoProvider(recorder2);
        final StandardPBEByteEncryptor byConfig = new StandardPBEByteEncryptor();
        byConfig.setConfig(config);
        assertTrue(Arrays.equals(encrypted, byConfig.encrypt(MESSAGE)));
        assertCallsUse(recorder2.getCalls(RecordingCryptoProvider.GET_CIPHER),
                "PBEWithMD5AndDES", "ProviderRef[default]");

        // The profile iterations (5) apply when neither is set
        final StandardPBEByteEncryptor byProfile = new StandardPBEByteEncryptor();
        byProfile.setPassword(PASSWORD);
        byProfile.setAlgorithm("PBEWithMD5AndDES");
        byProfile.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        assertFalse(Arrays.equals(encrypted, byProfile.encrypt(MESSAGE)));
        final StandardPBEByteEncryptor fiveIterations = new StandardPBEByteEncryptor();
        fiveIterations.setPassword(PASSWORD);
        fiveIterations.setAlgorithm("PBEWithMD5AndDES");
        fiveIterations.setKeyObtentionIterations(5);
        fiveIterations.setSaltGenerator(new StringFixedSaltGenerator("abcdefgh"));
        assertTrue(Arrays.equals(fiveIterations.encrypt(MESSAGE), byProfile.encrypt(MESSAGE)));
    }


    public void testSetProfileSelectsAlgorithmAndRandomIvGenerator() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setProfile(CryptoPolicy.PROFILE_PBE_AES256);
        encryptor.setCryptoProvider(recorder);
        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                "PBEWithHMACSHA512AndAES_256", "ProviderRef[default]");
        // Default RandomSaltGenerator + default RandomIvGenerator, both on
        // the instance crypto provider.
        assertEquals(2, recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));

        // Same as an explicit AES-256 + RandomIvGenerator configuration
        final StandardPBEByteEncryptor explicit = new StandardPBEByteEncryptor();
        explicit.setPassword(PASSWORD);
        explicit.setAlgorithm("PBEWithHMACSHA512AndAES_256");
        explicit.setIvGenerator(new RandomIvGenerator());
        assertTrue(Arrays.equals(MESSAGE, explicit.decrypt(encrypted)));

        // An explicit IV generator wins over the profile one
        final StandardPBEByteEncryptor noIv = new StandardPBEByteEncryptor();
        noIv.setPassword(PASSWORD);
        noIv.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        noIv.setIvGenerator(new NoIvGenerator());
        final StandardPBEByteEncryptor strong = new StandardPBEByteEncryptor();
        strong.setPassword(PASSWORD);
        strong.setAlgorithm("PBEWithMD5AndTripleDES");
        assertTrue(Arrays.equals(MESSAGE, strong.decrypt(noIv.encrypt(MESSAGE))));
    }


    public void testClonesGetResolvedCryptoProviderAndProfile() throws Exception {
        final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        encryptor.setCryptoProvider(recorder);
        final StandardPBEByteEncryptor[] clones = encryptor.cloneAndInitializeEncryptor(3);
        assertEquals(3, clones.length);
        assertSame(encryptor, clones[0]);
        for (int i = 1; i < clones.length; i++) {
            clones[i].initialize();
        }
        assertEquals(3, recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertEquals(6, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
        assertCallsUse(recorder.getCalls(RecordingCryptoProvider.GET_CIPHER),
                "PBEWithMD5AndTripleDES", "ProviderRef[default]");
        final byte[] encrypted = clones[1].encrypt(MESSAGE);
        assertTrue(Arrays.equals(MESSAGE, clones[2].decrypt(encrypted)));
        assertTrue(Arrays.equals(MESSAGE, clones[0].decrypt(encrypted)));

        // Clones of an encryptor using the global default get that instance
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        final StandardPBEByteEncryptor defaultEncryptor = new StandardPBEByteEncryptor();
        defaultEncryptor.setPassword(PASSWORD);
        final StandardPBEByteEncryptor[] defaultClones = defaultEncryptor.cloneAndInitializeEncryptor(2);
        CryptoProviders.reset();
        defaultClones[1].initialize();
        assertEquals(4, globalRecorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
    }


    private static void assertSetProfileRejected(
            final StandardPBEByteEncryptor encryptor, final String profileName) {
        try {
            encryptor.setProfile(profileName);
            fail("Profile should have been rejected: " + profileName);
        } catch (final IllegalArgumentException e) {
            // expected
        }
    }


    private static void assertCallsUse(final List<RecordingCryptoProvider.Call> calls,
            final String algorithm, final String providerRef) {
        assertFalse(calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(algorithm, call.getAlgorithm());
            assertTrue(call.toString(), call.toString().endsWith(", " + providerRef + ")"));
        }
    }

}
