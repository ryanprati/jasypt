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

import java.security.Permission;
import java.util.PropertyPermission;

import junit.framework.TestCase;

import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.salt.RandomSaltGenerator;

/**
 * Default construction must keep working (with the built-in defaults) when a
 * SecurityManager denies access to the jasypt system properties and to the
 * environment, as it did before the crypto SPI was introduced.
 */
public class CryptoSecurityManagerTest extends TestCase {

    /*
     * Denies reading jasypt.* system properties and environment variables;
     * allows everything else (including restoring the security manager).
     */
    private static final class DenyingSecurityManager extends SecurityManager {

        public void checkPermission(final Permission perm) {
            if (perm instanceof PropertyPermission &&
                    perm.getName().startsWith("jasypt.")) {
                throw new SecurityException("denied: " + perm);
            }
            if (perm instanceof RuntimePermission &&
                    perm.getName().startsWith("getenv.")) {
                throw new SecurityException("denied: " + perm);
            }
        }

        public void checkPermission(final Permission perm, final Object context) {
            checkPermission(perm);
        }

    }


    protected void setUp() throws Exception {
        super.setUp();
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    private static boolean installSecurityManager() {
        try {
            System.setSecurityManager(new DenyingSecurityManager());
            return true;
        } catch (UnsupportedOperationException e) {
            // Security manager not supported by this JVM: nothing to test
            return false;
        }
    }


    public void testDefaultConstructionUnderRestrictiveSecurityManager() throws Exception {
        final SecurityManager previous = System.getSecurityManager();
        if (!installSecurityManager()) {
            return;
        }
        try {
            assertEquals(RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                    CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_SALT).getSecureRandomAlgorithm());
            assertEquals(RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM,
                    CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_IV).getSecureRandomAlgorithm());
            assertEquals(JcaCryptoProvider.class, CryptoProviders.getDefault().getClass());
            assertEquals(8, new RandomSaltGenerator().generateSalt(8).length);
            assertEquals(16, new RandomIvGenerator().generateIv(16).length);
        } finally {
            System.setSecurityManager(previous);
        }
    }

}
