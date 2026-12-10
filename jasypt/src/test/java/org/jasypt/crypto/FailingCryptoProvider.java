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
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

/**
 * <p>
 * Test-scope {@link CryptoProvider} that refuses the selected methods
 * (named with the {@link RecordingCryptoProvider} method constants) and
 * delegates every other call to a {@link JcaCryptoProvider}. Wrap it in a
 * {@link RecordingCryptoProvider} to see which calls were attempted.
 * </p>
 * <p>
 * Lookup methods fail with the checked exception a JCA lookup would throw
 * ({@link NoSuchAlgorithmException}); <tt>createPBEParameterSpec</tt> and
 * <tt>getAlgorithms</tt> fail with an {@link IllegalStateException}. A
 * consumer that still works with a failing method is not routing that
 * request through the SPI.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 */
public class FailingCryptoProvider implements CryptoProvider {

    private final CryptoProvider delegate = new JcaCryptoProvider();
    private final Set<String> failingMethods;


    /**
     * @param failingMethods the methods to refuse (RecordingCryptoProvider
     *        constants).
     */
    public FailingCryptoProvider(final String[] failingMethods) {
        super();
        this.failingMethods =
            Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(failingMethods)));
    }


    /**
     * @return a provider refusing every method.
     */
    public static FailingCryptoProvider failingEverything() {
        return new FailingCryptoProvider(new String[] {
                RecordingCryptoProvider.GET_CIPHER,
                RecordingCryptoProvider.GET_SECRET_KEY_FACTORY,
                RecordingCryptoProvider.GET_MESSAGE_DIGEST,
                RecordingCryptoProvider.GET_SECURE_RANDOM,
                RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC,
                RecordingCryptoProvider.GET_ALGORITHMS
        });
    }


    private boolean fails(final String method) {
        return this.failingMethods.contains(method);
    }


    private static String message(final String method, final String algorithm) {
        return "FailingCryptoProvider refuses " + method + "(" + algorithm + ")";
    }


    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException,
                   NoSuchProviderException {
        if (fails(RecordingCryptoProvider.GET_CIPHER)) {
            throw new NoSuchAlgorithmException(message(RecordingCryptoProvider.GET_CIPHER, algorithm));
        }
        return this.delegate.getCipher(algorithm, provider);
    }


    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (fails(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY)) {
            throw new NoSuchAlgorithmException(
                    message(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY, algorithm));
        }
        return this.delegate.getSecretKeyFactory(algorithm, provider);
    }


    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (fails(RecordingCryptoProvider.GET_MESSAGE_DIGEST)) {
            throw new NoSuchAlgorithmException(
                    message(RecordingCryptoProvider.GET_MESSAGE_DIGEST, algorithm));
        }
        return this.delegate.getMessageDigest(algorithm, provider);
    }


    public SecureRandom getSecureRandom(final String algorithm)
            throws NoSuchAlgorithmException {
        if (fails(RecordingCryptoProvider.GET_SECURE_RANDOM)) {
            throw new NoSuchAlgorithmException(
                    message(RecordingCryptoProvider.GET_SECURE_RANDOM, algorithm));
        }
        return this.delegate.getSecureRandom(algorithm);
    }


    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull) {
        if (fails(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC)) {
            throw new IllegalStateException(
                    message(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC, null));
        }
        return this.delegate.createPBEParameterSpec(salt, iterations, ivOrNull);
    }


    public Set<String> getAlgorithms(final String serviceType) {
        if (fails(RecordingCryptoProvider.GET_ALGORITHMS)) {
            throw new IllegalStateException(message(RecordingCryptoProvider.GET_ALGORITHMS, serviceType));
        }
        return this.delegate.getAlgorithms(serviceType);
    }

}
