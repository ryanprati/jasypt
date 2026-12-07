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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

/**
 * <p>
 * Service Provider Interface (SPI) through which jasypt obtains every
 * cryptographic primitive it uses: {@link Cipher}, {@link SecretKeyFactory},
 * {@link MessageDigest} and {@link SecureRandom} instances, PBE parameter
 * specifications and the enumeration of registered algorithms.
 * </p>
 * <p>
 * The built-in implementation is {@link JcaCryptoProvider}, which reproduces
 * the JCA lookups jasypt has always performed. Alternative implementations
 * can be installed globally through {@link CryptoProviders} (programmatically,
 * with the <tt>jasypt.crypto.provider</tt> system property or with a
 * <tt>META-INF/services/org.jasypt.crypto.CryptoProvider</tt> file), which
 * allows moving to other algorithms or providers without changing the code
 * that uses jasypt.
 * </p>
 * <p>
 * <b>Contract for implementations:</b>
 * </p>
 * <ul>
 *   <li>Implementations <b>must be thread-safe</b>: a single instance is
 *       shared by every encryptor, digester and generator in the JVM and can
 *       be called concurrently.</li>
 *   <li>Implementations are consulted <b>only at initialization time</b>
 *       (from the <tt>initialize()</tt> methods of encryptors and digesters,
 *       or from the constructors of salt and IV generators) and when
 *       building per-message parameter specifications. The objects they
 *       return keep the per-instance lifecycle and synchronization of the
 *       classes that request them.</li>
 *   <li>Lookup failures are reported with the <b>standard JCA checked
 *       exceptions</b> ({@link NoSuchAlgorithmException},
 *       {@link NoSuchPaddingException}, {@link NoSuchProviderException}),
 *       exactly as the corresponding <tt>getInstance(...)</tt> methods of the
 *       JCA do. Callers keep their existing exception translation (for
 *       example into
 *       {@link org.jasypt.exceptions.EncryptionInitializationException}),
 *       so error behaviour does not depend on the provider in use.</li>
 *   <li>A <tt>null</tt> {@link ProviderRef} must be treated as
 *       {@link ProviderRef#defaultProvider()}.</li>
 * </ul>
 *
 * @since 1.9.4
 *
 * @author The JASYPT team
 *
 */
public interface CryptoProvider {


    /**
     * <p>
     * Returns a {@link Cipher} for the specified transformation, obtained
     * from the provider specified by <tt>provider</tt>.
     * </p>
     *
     * @param algorithm the name of the transformation (for example
     *        <tt>PBEWithMD5AndDES</tt>).
     * @param provider the provider to be used (a provider object, a provider
     *        name, or the default provider). <tt>null</tt> means default.
     * @return a new (uninitialized) Cipher.
     * @throws NoSuchAlgorithmException if the transformation is not available.
     * @throws NoSuchPaddingException if the padding scheme is not available.
     * @throws NoSuchProviderException if a provider name was specified and no
     *         such provider is registered.
     */
    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException,
                   NoSuchProviderException;


    /**
     * <p>
     * Returns a {@link SecretKeyFactory} for the specified algorithm, obtained
     * from the provider specified by <tt>provider</tt>.
     * </p>
     *
     * @param algorithm the name of the secret key algorithm.
     * @param provider the provider to be used (a provider object, a provider
     *        name, or the default provider). <tt>null</tt> means default.
     * @return a new SecretKeyFactory.
     * @throws NoSuchAlgorithmException if the algorithm is not available.
     * @throws NoSuchProviderException if a provider name was specified and no
     *         such provider is registered.
     */
    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException;


    /**
     * <p>
     * Returns a {@link MessageDigest} for the specified algorithm, obtained
     * from the provider specified by <tt>provider</tt>.
     * </p>
     *
     * @param algorithm the name of the digest algorithm (for example
     *        <tt>MD5</tt> or <tt>SHA-256</tt>).
     * @param provider the provider to be used (a provider object, a provider
     *        name, or the default provider). <tt>null</tt> means default.
     * @return a new MessageDigest.
     * @throws NoSuchAlgorithmException if the algorithm is not available.
     * @throws NoSuchProviderException if a provider name was specified and no
     *         such provider is registered.
     */
    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException;


    /**
     * <p>
     * Returns a {@link SecureRandom} implementing the specified random number
     * generation algorithm (for example <tt>SHA1PRNG</tt>).
     * </p>
     * <p>
     * Implementations must not silently replace an unavailable algorithm
     * with a different one: if the algorithm is not available, a
     * {@link NoSuchAlgorithmException} must be thrown.
     * </p>
     *
     * @param algorithm the name of the random number generation algorithm.
     * @return a new SecureRandom.
     * @throws NoSuchAlgorithmException if the algorithm is not available.
     */
    public SecureRandom getSecureRandom(final String algorithm)
            throws NoSuchAlgorithmException;


    /**
     * <p>
     * Creates the parameter specification used for initializing a PBE
     * {@link Cipher} with the specified salt, iteration count and (optional)
     * initialization vector.
     * </p>
     *
     * @param salt the salt.
     * @param iterations the iteration count.
     * @param ivOrNull the initialization vector, or <tt>null</tt> if no IV
     *        is to be included in the specification.
     * @return the parameter specification.
     */
    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull);


    /**
     * <p>
     * Returns the names of all the algorithms available for the specified
     * service type (for example <tt>Cipher</tt> or <tt>MessageDigest</tt>),
     * with the same semantics as
     * {@link java.security.Security#getAlgorithms(String)}.
     * </p>
     *
     * @param serviceType the name of the service type (case-insensitive).
     * @return a Set of Strings with the names of the algorithms (never
     *         <tt>null</tt>, but possibly empty).
     */
    public Set<String> getAlgorithms(final String serviceType);

}
