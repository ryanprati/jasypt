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

import java.net.URL;

/**
 * <p>
 * End-to-end discovery of the default {@link CryptoProvider} through
 * <tt>java.util.ServiceLoader</tt>
 * (<tt>META-INF/services/org.jasypt.crypto.CryptoProvider</tt>), in a
 * separate test JVM with a Bouncy Castle-backed provider
 * ({@link ServiceLoadedBouncyCastleCryptoProvider}).
 * </p>
 * <p>
 * Runs ONLY in the <tt>crypto-provider-serviceloader-discovery</tt> surefire
 * execution of <tt>jasypt/pom.xml</tt> (own forked JVM, no
 * <tt>jasypt.crypto.provider</tt> system property, <tt>src/test/serviceloader</tt>
 * added to the classpath). Anywhere else it fails.
 * </p>
 *
 * @since 1.9.4
 */
public class ServiceLoaderProviderDiscoveryForkedIT extends ForkedProviderDiscoveryTestSupport {

    protected Class<? extends RecordingCryptoProvider> getExpectedProviderClass() {
        return ServiceLoadedBouncyCastleCryptoProvider.class;
    }


    protected void assertDiscoveryConfiguration() {
        assertNull(
                "The " + CryptoProviders.SYSTEM_PROPERTY_PROVIDER + " system property must not be set " +
                "in the 'crypto-provider-serviceloader-discovery' surefire execution",
                System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER));
        final URL services = getServicesResource();
        assertNotNull(
                "This test must run in the 'crypto-provider-serviceloader-discovery' surefire execution " +
                "(forked JVM with src/test/serviceloader on the classpath): " + SERVICES_RESOURCE + 
                " not visible", 
                services);
        assertTrue(services.toString(), 
                services.toString().endsWith("/serviceloader/" + SERVICES_RESOURCE));
    }

}
