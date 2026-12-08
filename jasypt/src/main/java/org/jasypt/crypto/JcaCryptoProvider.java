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

import java.lang.reflect.Constructor;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEParameterSpec;

/**
 * <p>
 * Built-in {@link CryptoProvider}, backed directly by the Java Cryptography
 * Architecture (JCA/JCE). It reproduces exactly the lookups jasypt performed
 * before the introduction of the {@link CryptoProvider} SPI:
 * </p>
 * <ul>
 *   <li><tt>Cipher</tt>, <tt>SecretKeyFactory</tt> and
 *       <tt>MessageDigest</tt> are obtained with
 *       <tt>getInstance(algorithm, provider)</tt> when a provider object is
 *       referenced, <tt>getInstance(algorithm, providerName)</tt> when a
 *       provider name is referenced, and <tt>getInstance(algorithm)</tt>
 *       otherwise.</li>
 *   <li><tt>SecureRandom</tt> instances are obtained with
 *       <tt>SecureRandom.getInstance(algorithm)</tt>, without any fallback.</li>
 *   <li>PBE parameter specifications including an IV are built using the
 *       Java 8+ constructor
 *       <tt>PBEParameterSpec(byte[], int, AlgorithmParameterSpec)</tt>
 *       through reflection (so that the code still compiles at Java 6 source
 *       level), falling back to <tt>PBEParameterSpec(byte[], int)</tt>.</li>
 *   <li>Algorithm enumeration uses <tt>Security.getAlgorithms(type)</tt>.</li>
 * </ul>
 * <p>
 * Exceptions are those thrown by the JCA itself, unchanged.
 * </p>
 * <p>
 * This class is stateless and <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 *
 * @author The JASYPT team
 *
 */
public class JcaCryptoProvider implements CryptoProvider {


    /**
     * Creates a new instance of <tt>JcaCryptoProvider</tt>.
     */
    public JcaCryptoProvider() {
        super();
    }


    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException,
                   NoSuchProviderException {
        if (provider != null && provider.isProviderObject()) {
            return Cipher.getInstance(algorithm, provider.getProvider());
        } else if (provider != null && provider.isProviderName()) {
            return Cipher.getInstance(algorithm, provider.getProviderName());
        }
        return Cipher.getInstance(algorithm);
    }


    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (provider != null && provider.isProviderObject()) {
            return SecretKeyFactory.getInstance(algorithm, provider.getProvider());
        } else if (provider != null && provider.isProviderName()) {
            return SecretKeyFactory.getInstance(algorithm, provider.getProviderName());
        }
        return SecretKeyFactory.getInstance(algorithm);
    }


    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (provider != null && provider.isProviderObject()) {
            return MessageDigest.getInstance(algorithm, provider.getProvider());
        } else if (provider != null && provider.isProviderName()) {
            return MessageDigest.getInstance(algorithm, provider.getProviderName());
        }
        return MessageDigest.getInstance(algorithm);
    }


    public SecureRandom getSecureRandom(final String algorithm)
            throws NoSuchAlgorithmException {
        return SecureRandom.getInstance(algorithm);
    }


    /**
     * <p>
     * Creates a PBE parameter specification.
     * </p>
     * <p>
     * If <tt>ivOrNull</tt> is <tt>null</tt>, the result is
     * <tt>new PBEParameterSpec(salt, iterations)</tt>.
     * </p>
     * <p>
     * Otherwise, the Java 8+ constructor
     * <tt>PBEParameterSpec(byte[], int, AlgorithmParameterSpec)</tt> is invoked
     * through reflection with <tt>new IvParameterSpec(ivOrNull)</tt>. If that
     * fails for any reason (constructor not available on the running JVM, or
     * the IV being rejected), the result is
     * <tt>new PBEParameterSpec(salt, iterations)</tt>, and no exception is
     * thrown. This is exactly the behaviour of
     * <tt>StandardPBEByteEncryptor</tt> since jasypt 1.9.3. Note that an
     * empty (zero-length) IV array, as produced by
     * {@link org.jasypt.iv.NoIvGenerator}, is accepted by
     * <tt>IvParameterSpec</tt> and is therefore carried in the result.
     * </p>
     *
     * @param salt the salt.
     * @param iterations the iteration count.
     * @param ivOrNull the IV, or <tt>null</tt>.
     * @return the parameter specification (always a {@link PBEParameterSpec}).
     */
    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull) {

        if (ivOrNull == null) {
            return new PBEParameterSpec(salt, iterations);
        }

        PBEParameterSpec parameterSpec;

        try {
            final Class[] parameters = {byte[].class, int.class, AlgorithmParameterSpec.class};
            final Constructor<PBEParameterSpec> java8Constructor =
                PBEParameterSpec.class.getConstructor(parameters);

            final Object[] parameterValues =
                {salt, Integer.valueOf(iterations), new IvParameterSpec(ivOrNull)};

            parameterSpec = java8Constructor.newInstance(parameterValues);

        } catch (Exception e) {
            parameterSpec = new PBEParameterSpec(salt, iterations);
        }

        return parameterSpec;

    }


    public Set<String> getAlgorithms(final String serviceType) {
        return Security.getAlgorithms(serviceType);
    }

}
