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

/**
 * <p>
 * End-to-end discovery of the default {@link CryptoProvider} through the
 * <tt>-Djasypt.crypto.provider=&lt;FQCN&gt;</tt> system property, in a
 * separate test JVM with a Bouncy Castle-backed provider
 * ({@link SyspropBouncyCastleCryptoProvider}).
 * </p>
 * <p>
 * Runs ONLY in the <tt>crypto-provider-sysprop-discovery</tt> surefire
 * execution of <tt>jasypt/pom.xml</tt> (own forked JVM, system property set,
 * no services file on the classpath). Anywhere else it fails.
 * </p>
 *
 * @since 1.9.4
 */
public class SyspropProviderDiscoveryForkedIT extends ForkedProviderDiscoveryTestSupport {

    protected Class<? extends RecordingCryptoProvider> getExpectedProviderClass() {
        return SyspropBouncyCastleCryptoProvider.class;
    }


    protected void assertDiscoveryConfiguration() {
        assertEquals(
                "This test must run in the 'crypto-provider-sysprop-discovery' surefire execution " +
                "(forked JVM started with -D" + CryptoProviders.SYSTEM_PROPERTY_PROVIDER + "=" +
                SyspropBouncyCastleCryptoProvider.class.getName() + ")",
                SyspropBouncyCastleCryptoProvider.class.getName(),
                System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER));
        // Nothing else could have served the provider
        assertNull("No " + SERVICES_RESOURCE + " may be visible in this JVM", getServicesResource());
    }

}
