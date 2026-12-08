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

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;


/**
 * <p>
 * Optional extension of {@link PBEConfig} for configuration objects that
 * can also carry the {@link CryptoProvider} to be used by the PBE
 * encryptors for obtaining their <tt>Cipher</tt>, <tt>SecretKeyFactory</tt>
 * and PBE parameter spec objects.
 * </p>
 * <p>
 * This is a separate interface (instead of a new method in
 * {@link PBEConfig}) so that existing {@link PBEConfig} implementations
 * keep compiling unchanged. Encryptors check whether their config object
 * implements this interface and, if it does and
 * {@link #getCryptoProvider()} returns a non-null value, use that
 * provider.
 * </p>
 * <p>
 * Precedence applied by the encryptors: a provider set explicitly on the
 * encryptor (<tt>setCryptoProvider</tt>) wins over the one returned by
 * this config object, which in turn wins over
 * {@link CryptoProviders#getDefault()}.
 * </p>
 * 
 * @since 1.9.4
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public interface CryptoProviderAwarePBEConfig extends PBEConfig {

    
    /**
     * <p>
     * Returns the {@link CryptoProvider} to be used by the encryptor for
     * obtaining its cryptographic primitives.
     * </p>
     * <p>
     * If this method returns <tt>null</tt>, the encryptor will use its own
     * explicitly set provider or, if none, the default one
     * ({@link CryptoProviders#getDefault()}).
     * </p>
     * 
     * @return the crypto provider to be used, or <tt>null</tt> if not set.
     */
    public CryptoProvider getCryptoProvider();

    
}
