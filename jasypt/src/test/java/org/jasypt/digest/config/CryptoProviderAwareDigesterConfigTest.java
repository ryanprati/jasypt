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
package org.jasypt.digest.config;

import java.security.Provider;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.salt.SaltGenerator;


/**
 * Tests for {@link CryptoProviderAwareDigesterConfig} and its implementation
 * in {@link SimpleDigesterConfig} and subclasses.
 */
public class CryptoProviderAwareDigesterConfigTest extends TestCase {


    public void testSimpleDigesterConfig() throws Exception {
        assertDefaultNullAndSetGet(new SimpleDigesterConfig());
    }


    public void testSimpleStringDigesterConfig() throws Exception {
        assertDefaultNullAndSetGet(new SimpleStringDigesterConfig());
    }


    public void testEnvironmentDigesterConfig() throws Exception {
        assertDefaultNullAndSetGet(new EnvironmentDigesterConfig());
    }


    public void testEnvironmentStringDigesterConfig() throws Exception {
        assertDefaultNullAndSetGet(new EnvironmentStringDigesterConfig());
    }


    public void testSubclassesInheritCryptoProviderAwareness() throws Exception {
        assertEquals(SimpleDigesterConfig.class,
                EnvironmentDigesterConfig.class.getMethod("getCryptoProvider").getDeclaringClass());
        assertEquals(SimpleDigesterConfig.class,
                EnvironmentStringDigesterConfig.class.getMethod("setCryptoProvider", CryptoProvider.class)
                        .getDeclaringClass());
        assertEquals(SimpleDigesterConfig.class,
                SimpleStringDigesterConfig.class.getMethod("setCryptoProvider", CryptoProvider.class)
                        .getDeclaringClass());
    }


    public void testSimpleDigesterConfigIsStillADigesterConfig() throws Exception {
        final Object config = new SimpleDigesterConfig();
        assertTrue(config instanceof DigesterConfig);
        assertTrue(config instanceof CryptoProviderAwareDigesterConfig);
        assertFalse(config instanceof StringDigesterConfig);

        final Object stringConfig = new SimpleStringDigesterConfig();
        assertTrue(stringConfig instanceof StringDigesterConfig);
        assertTrue(stringConfig instanceof CryptoProviderAwareDigesterConfig);
    }


    public void testPlainDigesterConfigImplementationIsNotCryptoProviderAware() throws Exception {
        // A third-party DigesterConfig written against the old interface still
        // compiles unchanged and is simply not crypto-provider-aware.
        final DigesterConfig legacyConfig = new LegacyDigesterConfig();
        assertFalse(legacyConfig instanceof CryptoProviderAwareDigesterConfig);
        assertEquals("SHA-1", legacyConfig.getAlgorithm());
    }


    private static void assertDefaultNullAndSetGet(final SimpleDigesterConfig config) {
        assertTrue(config instanceof CryptoProviderAwareDigesterConfig);
        final CryptoProviderAwareDigesterConfig aware = config;
        assertNull(aware.getCryptoProvider());

        final CryptoProvider cryptoProvider = new JcaCryptoProvider();
        config.setCryptoProvider(cryptoProvider);
        assertSame(cryptoProvider, aware.getCryptoProvider());

        final CryptoProvider other = new JcaCryptoProvider();
        config.setCryptoProvider(other);
        assertSame(other, aware.getCryptoProvider());

        config.setCryptoProvider(null);
        assertNull(aware.getCryptoProvider());
    }


    private static final class LegacyDigesterConfig implements DigesterConfig {

        public String getAlgorithm() {
            return "SHA-1";
        }

        public Integer getSaltSizeBytes() {
            return null;
        }

        public Integer getIterations() {
            return null;
        }

        public SaltGenerator getSaltGenerator() {
            return null;
        }

        public String getProviderName() {
            return null;
        }

        public Provider getProvider() {
            return null;
        }

        public Boolean getInvertPositionOfSaltInMessageBeforeDigesting() {
            return null;
        }

        public Boolean getInvertPositionOfPlainSaltInEncryptionResults() {
            return null;
        }

        public Boolean getUseLenientSaltSizeCheck() {
            return null;
        }

        public Integer getPoolSize() {
            return null;
        }

    }

}
