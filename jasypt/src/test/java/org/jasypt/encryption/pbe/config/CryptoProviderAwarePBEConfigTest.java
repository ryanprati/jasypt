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
package org.jasypt.encryption.pbe.config;

import java.security.Provider;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.iv.IvGenerator;
import org.jasypt.salt.SaltGenerator;


/**
 * Tests for {@link CryptoProviderAwarePBEConfig} and its implementation in
 * {@link SimplePBEConfig} and subclasses.
 */
public class CryptoProviderAwarePBEConfigTest extends TestCase {


    public void testSimplePBEConfig() throws Exception {
        assertDefaultNullAndSetGet(new SimplePBEConfig());
    }


    public void testSimpleStringPBEConfig() throws Exception {
        assertDefaultNullAndSetGet(new SimpleStringPBEConfig());
    }


    public void testEnvironmentPBEConfig() throws Exception {
        assertDefaultNullAndSetGet(new EnvironmentPBEConfig());
    }


    public void testEnvironmentStringPBEConfig() throws Exception {
        assertDefaultNullAndSetGet(new EnvironmentStringPBEConfig());
    }


    /*
     * WebPBEConfig and WebStringPBEConfig register every new instance in the
     * global WebPBEConfigRegistry singleton (which has no way to unregister),
     * so they are checked at type level only, to avoid leaking global state.
     */
    public void testWebConfigsInheritCryptoProviderAwareness() throws Exception {
        assertTrue(CryptoProviderAwarePBEConfig.class.isAssignableFrom(WebPBEConfig.class));
        assertTrue(CryptoProviderAwarePBEConfig.class.isAssignableFrom(WebStringPBEConfig.class));
        assertEquals(SimplePBEConfig.class,
                WebPBEConfig.class.getMethod("getCryptoProvider").getDeclaringClass());
        assertEquals(SimplePBEConfig.class,
                WebStringPBEConfig.class.getMethod("setCryptoProvider", CryptoProvider.class)
                        .getDeclaringClass());
    }


    public void testSimplePBEConfigIsStillAPBEConfig() throws Exception {
        final Object config = new SimplePBEConfig();
        assertTrue(config instanceof PBEConfig);
        assertTrue(config instanceof PBECleanablePasswordConfig);
        assertTrue(config instanceof CryptoProviderAwarePBEConfig);
    }


    public void testPlainPBEConfigImplementationIsNotCryptoProviderAware() throws Exception {
        // A third-party PBEConfig written against the old interface still
        // compiles unchanged and is simply not crypto-provider-aware.
        final PBEConfig legacyConfig = new LegacyPBEConfig();
        assertFalse(legacyConfig instanceof CryptoProviderAwarePBEConfig);
        assertEquals("PBEWithMD5AndDES", legacyConfig.getAlgorithm());
    }


    private static void assertDefaultNullAndSetGet(final SimplePBEConfig config) {
        assertTrue(config instanceof CryptoProviderAwarePBEConfig);
        final CryptoProviderAwarePBEConfig aware = config;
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


    private static final class LegacyPBEConfig implements PBEConfig {

        public String getAlgorithm() {
            return "PBEWithMD5AndDES";
        }

        public String getPassword() {
            return "password";
        }

        public Integer getKeyObtentionIterations() {
            return null;
        }

        public SaltGenerator getSaltGenerator() {
            return null;
        }

        public IvGenerator getIvGenerator() {
            return null;
        }

        public String getProviderName() {
            return null;
        }

        public Provider getProvider() {
            return null;
        }

        public Integer getPoolSize() {
            return null;
        }

    }

}
