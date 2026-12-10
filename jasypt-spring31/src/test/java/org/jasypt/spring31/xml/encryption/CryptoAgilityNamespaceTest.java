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
package org.jasypt.spring31.xml.encryption;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.ByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.StringDigester;
import org.jasypt.encryption.BigDecimalEncryptor;
import org.jasypt.encryption.BigIntegerEncryptor;
import org.jasypt.encryption.ByteEncryptor;
import org.jasypt.encryption.StringEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.springframework.context.support.ClassPathXmlApplicationContext;

/**
 * Tests the crypto-agility attributes of the <tt>encryption</tt> namespace:
 * <tt>profile</tt> and <tt>crypto-provider</tt> on the encryptor and digester
 * elements, and <tt>crypto-provider</tt> on <tt>encryptor-config</tt> and
 * <tt>digester-config</tt> (see <tt>crypto-agility-spring.xml</tt>).
 * Behaviour without these attributes is covered by the existing
 * <tt>TestSpringConfiguration</tt>.
 */
public class CryptoAgilityNamespaceTest extends TestCase {

    private static final String CONTEXT = "crypto-agility-spring.xml";
    private static final String PASSWORD = "jasypt";
    private static final String MESSAGE = "Crypto agility for the Spring namespace";

    private static final String DES = "PBEWithMD5AndDES";
    private static final String TRIPLE_DES = "PBEWithMD5AndTripleDES";
    private static final String SHA1_DESEDE = "PBEWithSHA1AndDESede";

    private static final String PBE_STRONG_ALGORITHM_PROPERTY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_STRONG, CryptoPolicy.KEY_ALGORITHM);
    private static final String PBE_STRONG_ITERATIONS_PROPERTY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_STRONG, CryptoPolicy.KEY_ITERATIONS);


    private ClassPathXmlApplicationContext ctx = null;
    private final Map<String,String> savedSystemProperties = new HashMap<String,String>();



    protected void setUp() throws Exception {
        super.setUp();
        CryptoPolicy.reset();
        CryptoProviders.reset();
    }


    protected void tearDown() throws Exception {
        try {
            if (this.ctx != null) {
                this.ctx.close();
                this.ctx = null;
            }
        } finally {
            final Iterator<Map.Entry<String,String>> iter =
                this.savedSystemProperties.entrySet().iterator();
            while (iter.hasNext()) {
                final Map.Entry<String,String> entry = iter.next();
                if (entry.getValue() == null) {
                    System.clearProperty(entry.getKey());
                } else {
                    System.setProperty(entry.getKey(), entry.getValue());
                }
            }
            this.savedSystemProperties.clear();
            CryptoPolicy.reset();
            CryptoProviders.reset();
            super.tearDown();
        }
    }



    /*
     * profile
     */

    public void testEncryptorWithoutNewAttributesKeepsDefaultAlgorithm() throws Exception {
        final StringEncryptor encryptor = (StringEncryptor) context().getBean("plainEncryptor");
        assertEncryptsWith(encryptor, DES, TRIPLE_DES);
    }


    public void testProfileSelectsEncryptorAlgorithm() throws Exception {
        final StringEncryptor encryptor = (StringEncryptor) context().getBean("profileEncryptor");
        assertEncryptsWith(encryptor, TRIPLE_DES, DES);
        assertEquals(MESSAGE, encryptor.decrypt(newEncryptor(TRIPLE_DES).encrypt(MESSAGE)));
    }


    public void testExplicitAlgorithmWinsOverEncryptorProfile() throws Exception {
        final StringEncryptor encryptor =
            (StringEncryptor) context().getBean("explicitAlgorithmEncryptor");
        assertEncryptsWith(encryptor, DES, TRIPLE_DES);
    }


    public void testConfigBeanWinsOverEncryptorProfile() throws Exception {
        final StringEncryptor encryptor = (StringEncryptor) context().getBean("configBeanEncryptor");
        assertEncryptsWith(encryptor, DES, TRIPLE_DES);
    }


    public void testProfileSelectsDigesterSettings() throws Exception {
        final StringDigester digester = (StringDigester) context().getBean("profileDigester");
        // password.strong: SHA-256, 100000 iterations, 16 bytes salt
        assertDigestsWith(digester, newDigester("SHA-256", 100000, 16), newDigester("SHA-256", 1000, 16));
        assertFalse(matches(newDigester("MD5", 1000, 8), MESSAGE, digester.digest(MESSAGE)));
    }


    public void testExplicitAlgorithmWinsOverDigesterProfile() throws Exception {
        final StringDigester digester =
            (StringDigester) context().getBean("explicitAlgorithmDigester");
        // algorithm from the attribute, iterations and salt size from password.strong
        assertDigestsWith(digester, newDigester("SHA-1", 100000, 16), newDigester("SHA-256", 100000, 16));
    }


    public void testConfigBeanWinsOverDigesterProfile() throws Exception {
        final StringDigester digester = (StringDigester) context().getBean("configBeanDigester");
        // algorithm from the config-bean, iterations and salt size from password.strong
        assertDigestsWith(digester, newDigester("SHA-1", 100000, 16), newDigester("SHA-256", 100000, 16));
    }


    public void testSystemPropertyOverridesProfileOfEncryptor() throws Exception {
        setSystemProperty(PBE_STRONG_ALGORITHM_PROPERTY, SHA1_DESEDE);

        final StringEncryptor encryptor = (StringEncryptor) context().getBean("profileEncryptor");
        assertEncryptsWith(encryptor, SHA1_DESEDE, TRIPLE_DES);

        final StringEncryptor recorded = (StringEncryptor) context().getBean("profileProviderEncryptor");
        recorded.encrypt(MESSAGE);
        assertEquals(Collections.singletonList(SHA1_DESEDE),
                provider("profileEncryptorProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));

        // Explicit attributes and config beans still win over the overridden profile
        assertEncryptsWith(
                (StringEncryptor) context().getBean("explicitAlgorithmEncryptor"), DES, SHA1_DESEDE);
        assertEncryptsWith(
                (StringEncryptor) context().getBean("configBeanEncryptor"), DES, SHA1_DESEDE);
    }


    public void testUnknownProfileFailsContextCreation() throws Exception {
        assertContextCreationFails("crypto-agility-unknown-profile-spring.xml",
                IllegalArgumentException.class, "pbe.doesnotexist");
    }


    public void testPBEProfileOnDigesterFailsContextCreation() throws Exception {
        assertContextCreationFails("crypto-agility-pbe-profile-on-digester-spring.xml",
                IllegalArgumentException.class, "pbe.strong");
    }


    public void testDigestProfileOnEncryptorFailsContextCreation() throws Exception {
        assertContextCreationFails("crypto-agility-digest-profile-on-encryptor-spring.xml",
                IllegalArgumentException.class, "password.strong");
    }


    public void testInvalidConfiguredProfileValueFailsContextCreation() throws Exception {
        setSystemProperty(PBE_STRONG_ITERATIONS_PROPERTY, "notanumber");
        assertContextCreationFails(CONTEXT,
                EncryptionInitializationException.class, "notanumber");
    }



    /*
     * crypto-provider
     */

    public void testCryptoProviderAndProfileOnStringEncryptor() throws Exception {
        final StringEncryptor encryptor =
            (StringEncryptor) context().getBean("profileProviderEncryptor");
        assertEncryptsWith(encryptor, TRIPLE_DES, DES);
        final RecordingCryptoProvider provider = provider("profileEncryptorProvider");
        assertEquals(Collections.singletonList(TRIPLE_DES),
                provider.getRequestedAlgorithms(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertOnly(TRIPLE_DES, provider.getRequestedAlgorithms(RecordingCryptoProvider.GET_CIPHER));
        // The default salt generator is built on the encryptor's provider
        assertFalse(provider.getRequestedAlgorithms(RecordingCryptoProvider.GET_SECURE_RANDOM).isEmpty());
    }


    public void testCryptoProviderOnByteEncryptor() throws Exception {
        final ByteEncryptor encryptor = (ByteEncryptor) context().getBean("providerByteEncryptor");
        final byte[] message = new byte[] { 5, 7, 13 };
        assertTrue(Arrays.equals(message, encryptor.decrypt(encryptor.encrypt(message))));
        assertEquals(Collections.singletonList(DES),
                provider("byteEncryptorProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
    }


    public void testCryptoProviderAndProfileOnPooledEncryptor() throws Exception {
        final StringEncryptor encryptor =
            (StringEncryptor) context().getBean("pooledProviderEncryptor");
        assertEquals("org.jasypt.encryption.pbe.PooledPBEStringEncryptor", encryptor.getClass().getName());
        for (int i = 0; i < 4; i++) {
            assertEncryptsWith(encryptor, TRIPLE_DES, DES);
        }
        final List<String> requested =
            provider("pooledEncryptorProvider").getRequestedAlgorithms(
                    RecordingCryptoProvider.GET_SECRET_KEY_FACTORY);
        assertFalse(requested.isEmpty());
        assertOnly(TRIPLE_DES, requested);
    }


    public void testCryptoProviderOnBigDecimalEncryptor() throws Exception {
        final BigDecimalEncryptor encryptor =
            (BigDecimalEncryptor) context().getBean("providerBigDecimalEncryptor");
        final BigDecimal message = new BigDecimal("-12345.6789");
        assertEquals(message, encryptor.decrypt(encryptor.encrypt(message)));
        assertEquals(Collections.singletonList(DES),
                provider("bigDecimalEncryptorProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
    }


    public void testCryptoProviderOnBigIntegerEncryptor() throws Exception {
        final BigIntegerEncryptor encryptor =
            (BigIntegerEncryptor) context().getBean("providerBigIntegerEncryptor");
        final BigInteger message = new BigInteger("-1234567890123456789");
        assertEquals(message, encryptor.decrypt(encryptor.encrypt(message)));
        assertEquals(Collections.singletonList(DES),
                provider("bigIntegerEncryptorProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
    }


    public void testCryptoProviderOnEncryptorConfig() throws Exception {
        final StringEncryptor encryptor =
            (StringEncryptor) context().getBean("configProviderEncryptor");
        assertEncryptsWith(encryptor, DES, TRIPLE_DES);
        assertEquals(Collections.singletonList(DES),
                provider("encryptorConfigProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
    }


    public void testEncryptorCryptoProviderWinsOverConfigCryptoProvider() throws Exception {
        final StringEncryptor encryptor =
            (StringEncryptor) context().getBean("elementProviderEncryptor");
        assertEncryptsWith(encryptor, DES, TRIPLE_DES);
        assertEquals(Collections.singletonList(DES),
                provider("encryptorElementProvider").getRequestedAlgorithms(
                        RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
        assertTrue(provider("overriddenEncryptorConfigProvider").getRequestedAlgorithms(
                RecordingCryptoProvider.GET_SECRET_KEY_FACTORY).isEmpty());
        assertTrue(provider("overriddenEncryptorConfigProvider").getRequestedAlgorithms(
                RecordingCryptoProvider.GET_CIPHER).isEmpty());
    }


    public void testCryptoProviderAndProfileOnByteDigester() throws Exception {
        final ByteDigester digester = (ByteDigester) context().getBean("providerByteDigester");
        final byte[] message = new byte[] { 1, 2, 3 };
        assertTrue(digester.matches(message, digester.digest(message)));
        final List<String> requested =
            provider("byteDigesterProvider").getRequestedAlgorithms(
                    RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertFalse(requested.isEmpty());
        assertOnly("MD5", requested);
    }


    public void testCryptoProviderAndProfileOnPooledDigester() throws Exception {
        final StringDigester digester =
            (StringDigester) context().getBean("pooledProviderDigester");
        assertEquals("org.jasypt.digest.PooledStringDigester", digester.getClass().getName());
        assertDigestsWith(digester, newDigester("SHA-256", 100000, 16), newDigester("MD5", 1000, 8));
        final List<String> requested =
            provider("pooledDigesterProvider").getRequestedAlgorithms(
                    RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertFalse(requested.isEmpty());
        assertOnly("SHA-256", requested);
    }


    public void testCryptoProviderOnDigesterConfig() throws Exception {
        final StringDigester digester =
            (StringDigester) context().getBean("configProviderDigester");
        assertDigestsWith(digester, newDigester("SHA-1", 1000, 8), newDigester("MD5", 1000, 8));
        final List<String> requested =
            provider("digesterConfigProvider").getRequestedAlgorithms(
                    RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertFalse(requested.isEmpty());
        assertOnly("SHA-1", requested);
    }


    public void testDigesterCryptoProviderWinsOverConfigCryptoProvider() throws Exception {
        final StringDigester digester =
            (StringDigester) context().getBean("elementProviderDigester");
        assertDigestsWith(digester, newDigester("SHA-1", 1000, 8), newDigester("MD5", 1000, 8));
        final List<String> requested =
            provider("digesterElementProvider").getRequestedAlgorithms(
                    RecordingCryptoProvider.GET_MESSAGE_DIGEST);
        assertFalse(requested.isEmpty());
        assertOnly("SHA-1", requested);
        assertTrue(provider("overriddenDigesterConfigProvider").getRequestedAlgorithms(
                RecordingCryptoProvider.GET_MESSAGE_DIGEST).isEmpty());
    }



    /*
     * Helpers
     */

    private ClassPathXmlApplicationContext context() {
        if (this.ctx == null) {
            this.ctx = new ClassPathXmlApplicationContext(new String[] { CONTEXT });
        }
        return this.ctx;
    }


    private RecordingCryptoProvider provider(final String beanName) {
        return (RecordingCryptoProvider) context().getBean(beanName);
    }


    private void setSystemProperty(final String key, final String value) {
        if (!this.savedSystemProperties.containsKey(key)) {
            this.savedSystemProperties.put(key, System.getProperty(key));
        }
        System.setProperty(key, value);
    }


    private static StandardPBEStringEncryptor newEncryptor(final String algorithm) {
        final StandardPBEStringEncryptor encryptor = new StandardPBEStringEncryptor();
        encryptor.setPassword(PASSWORD);
        encryptor.setAlgorithm(algorithm);
        return encryptor;
    }


    private static StandardStringDigester newDigester(
            final String algorithm, final int iterations, final int saltSizeBytes) {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setAlgorithm(algorithm);
        digester.setIterations(iterations);
        digester.setSaltSizeBytes(saltSizeBytes);
        return digester;
    }


    /*
     * Asserts that the output of the encryptor decrypts with an explicitly
     * configured encryptor using the expected algorithm, and not with one
     * using the other algorithm. A wrong key may pass the padding check and
     * return garbage, so "not decrypting" means "exception or different
     * result", which keeps the test deterministic.
     */
    private static void assertEncryptsWith(final StringEncryptor encryptor,
            final String expectedAlgorithm, final String otherAlgorithm) {
        final String encrypted = encryptor.encrypt(MESSAGE);
        assertEquals(MESSAGE, encryptor.decrypt(encrypted));
        assertEquals(MESSAGE, newEncryptor(expectedAlgorithm).decrypt(encrypted));
        assertFalse(decrypts(newEncryptor(otherAlgorithm), encrypted));
    }


    private static boolean decrypts(final StringEncryptor encryptor, final String encrypted) {
        try {
            return MESSAGE.equals(encryptor.decrypt(encrypted));
        } catch (final EncryptionOperationNotPossibleException e) {
            return false;
        }
    }


    private static void assertDigestsWith(final StringDigester digester,
            final StringDigester expected, final StringDigester other) {
        final String digest = digester.digest(MESSAGE);
        assertTrue(digester.matches(MESSAGE, digest));
        assertTrue(expected.matches(MESSAGE, digest));
        assertTrue(digester.matches(MESSAGE, expected.digest(MESSAGE)));
        assertFalse(matches(other, MESSAGE, digest));
    }


    private static boolean matches(
            final StringDigester digester, final String message, final String digest) {
        try {
            return digester.matches(message, digest);
        } catch (final EncryptionOperationNotPossibleException e) {
            return false;
        }
    }


    private static void assertOnly(final String expected, final List<String> actual) {
        for (final String value : actual) {
            assertEquals(actual.toString(), expected, value);
        }
    }


    private static void assertContextCreationFails(final String resource,
            final Class<? extends Throwable> expectedCause, final String messagePart) {
        ClassPathXmlApplicationContext failed = null;
        try {
            failed = new ClassPathXmlApplicationContext(new String[] { resource });
        } catch (final RuntimeException e) {
            Throwable cause = e;
            while (cause != null) {
                if (expectedCause.isInstance(cause)
                        && cause.getMessage() != null
                        && cause.getMessage().indexOf(messagePart) >= 0) {
                    return;
                }
                cause = cause.getCause();
            }
            fail("Expected a " + expectedCause.getName() + " mentioning \"" + messagePart +
                    "\" in the cause chain of: " + e);
        } finally {
            if (failed != null) {
                failed.close();
            }
        }
        fail("Context creation should have failed: " + resource);
    }

}
