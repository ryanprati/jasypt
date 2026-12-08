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
package org.jasypt.salt;

import java.security.SecureRandom;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.exceptions.EncryptionInitializationException;

/**
 * <p>
 * This implementation of {@link SaltGenerator} holds a <b>secure</b> random 
 * generator which can be used for generating random salts for encryption 
 * or digesting.
 * </p>
 * <p>
 * The algorithm used for random number generation can be configured at 
 * instantiation time. If not, the default algorithm will be used. Since
 * 1.9.4, this default is resolved through {@link CryptoPolicy}, profile
 * <tt>random.salt</tt>, key <tt>secureRandomAlgorithm</tt>: system property
 * <tt>jasypt.crypto.random.salt.secureRandomAlgorithm</tt>, then environment
 * variable <tt>JASYPT_CRYPTO_RANDOM_SALT_SECURE_RANDOM_ALGORITHM</tt>, then the
 * <tt>jasypt-crypto.properties</tt> file, then the built-in default
 * {@link #DEFAULT_SECURE_RANDOM_ALGORITHM} (<tt>SHA1PRNG</tt>). An algorithm
 * specified explicitly at instantiation time always wins over the policy.
 * </p>
 * <p>
 * Since 1.9.4, the {@link SecureRandom} is obtained through the
 * {@link CryptoProvider} SPI: from {@link CryptoProviders#getDefault()} at
 * instantiation time (or from the provider passed to the constructor), or
 * from the provider set with
 * {@link #setCryptoProvider(CryptoProvider)}. There is no fallback: if the
 * algorithm is not available, an {@link EncryptionInitializationException}
 * is thrown.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 * 
 * @since 1.2
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public class RandomSaltGenerator implements SaltGenerator {
    
    /**
     * The built-in default of profile <tt>random.salt</tt> (key
     * <tt>secureRandomAlgorithm</tt>): SHA1PRNG. The effective default
     * algorithm used by the no-arg constructor is resolved through
     * {@link CryptoPolicy} and may be overridden by configuration.
     */
    public static final String DEFAULT_SECURE_RANDOM_ALGORITHM = "SHA1PRNG";
    
    private final String secureRandomAlgorithm;

    /*
     * Volatile so that a SecureRandom replaced by setCryptoProvider() is
     * safely published; each instance is always fully initialized before
     * being assigned.
     */
    private volatile SecureRandom random;
    
    
    /**
     * <p>
     * Creates a new instance of <tt>RandomSaltGenerator</tt> using the
     * default secure random number generation algorithm.
     * </p>
     * <p>
     * The algorithm is resolved through {@link CryptoPolicy} (profile
     * <tt>random.salt</tt>, built-in default
     * {@link #DEFAULT_SECURE_RANDOM_ALGORITHM}), and the
     * {@link SecureRandom} is obtained from
     * {@link CryptoProviders#getDefault()}.
     * </p>
     *
     * @throws EncryptionInitializationException if the algorithm is not
     *         available.
     */
    public RandomSaltGenerator() {
        this(CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_SALT).getSecureRandomAlgorithm());
    }
    
    
    /**
     * Creates a new instance of <tt>RandomSaltGenerator</tt> specifying a 
     * secure random number generation algorithm.
     * 
     * @since 1.5
     * 
     */
    public RandomSaltGenerator(final String secureRandomAlgorithm) {
        this(secureRandomAlgorithm, null);
    }


    /**
     * <p>
     * Creates a new instance of <tt>RandomSaltGenerator</tt> specifying a
     * secure random number generation algorithm and the
     * {@link CryptoProvider} from which the {@link SecureRandom} is obtained.
     * Unlike calling {@link #setCryptoProvider(CryptoProvider)} after
     * instantiation, the default provider is not consulted at all when a
     * provider is specified.
     * </p>
     *
     * @since 1.9.4
     *
     * @param secureRandomAlgorithm the secure random algorithm.
     * @param cryptoProvider the provider to be used, or <tt>null</tt> for
     *        the default provider ({@link CryptoProviders#getDefault()}).
     * @throws EncryptionInitializationException if the algorithm is not
     *         available from the provider.
     */
    public RandomSaltGenerator(final String secureRandomAlgorithm, final CryptoProvider cryptoProvider) {
        super();
        this.secureRandomAlgorithm = secureRandomAlgorithm;
        this.random = CryptoProviders.obtainSecureRandom(cryptoProvider, secureRandomAlgorithm);
    }


    /**
     * <p>
     * Sets the {@link CryptoProvider} from which the {@link SecureRandom} is
     * obtained, re-obtaining it with the same algorithm (the one resolved
     * at instantiation time). If <tt>null</tt>, the default provider
     * ({@link CryptoProviders#getDefault()}) is used again.
     * </p>
     * <p>
     * If the algorithm is not available from the specified provider, an
     * {@link EncryptionInitializationException} is thrown and the current
     * {@link SecureRandom} is kept.
     * </p>
     *
     * @since 1.9.4
     *
     * @param cryptoProvider the provider to be used, or <tt>null</tt> for
     *        the default provider.
     * @throws EncryptionInitializationException if the algorithm is not
     *         available from the provider.
     */
    public void setCryptoProvider(final CryptoProvider cryptoProvider) {
        this.random =
            CryptoProviders.obtainSecureRandom(cryptoProvider, this.secureRandomAlgorithm);
    }

    

    /**
     * Generate a random salt of the specified length in bytes.
     * 
     * @param lengthBytes length in bytes.
     * @return the generated salt. 
     */
    public byte[] generateSalt(final int lengthBytes) {
        final byte[] salt = new byte[lengthBytes];
        final SecureRandom secureRandom = this.random;
        synchronized (secureRandom) {
            secureRandom.nextBytes(salt);
        }
        return salt;
    }


    /**
     * This salt generator needs the salt to be included unencrypted in 
     * encryption results, because of its being random. This method will always 
     * return true.
     * 
     * @return true
     */
    public boolean includePlainSaltInEncryptionResults() {
        return true;
    }

    
}
