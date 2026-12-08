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
 * Test-scope, Bouncy Castle-backed {@link CryptoProvider} used to verify
 * end-to-end discovery through the <tt>java.util.ServiceLoader</tt>
 * in a separate test JVM: a {@link RecordingCryptoProvider} that delegates to
 * a {@link BouncyCastleCryptoProvider}, so that the test can tell which
 * discovery path served it and which JCA provider served each primitive.
 * It is named only in <tt>src/test/serviceloader/META-INF/services/org.jasypt.crypto.CryptoProvider</tt>,
 * which is added to the classpath of the <tt>crypto-provider-serviceloader-discovery</tt>
 * surefire execution (forked JVM) only, never to the default test classpath.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 */
public class ServiceLoadedBouncyCastleCryptoProvider extends RecordingCryptoProvider {

    public ServiceLoadedBouncyCastleCryptoProvider() {
        super(new BouncyCastleCryptoProvider());
    }

}
