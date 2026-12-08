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
package org.jasypt.spring31.xml.encryption;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.ProviderRef;

/**
 * Test-scope {@link CryptoProvider} that records the requests it receives
 * and delegates them to a {@link JcaCryptoProvider}. (The core's
 * <tt>RecordingCryptoProvider</tt> is test-scope in the core module and
 * therefore not on this module's classpath.)
 */
public class RecordingCryptoProvider implements CryptoProvider {

    public static final String GET_CIPHER = "getCipher";
    public static final String GET_SECRET_KEY_FACTORY = "getSecretKeyFactory";
    public static final String GET_MESSAGE_DIGEST = "getMessageDigest";
    public static final String GET_SECURE_RANDOM = "getSecureRandom";
    public static final String CREATE_PBE_PARAMETER_SPEC = "createPBEParameterSpec";
    public static final String GET_ALGORITHMS = "getAlgorithms";


    private final CryptoProvider delegate = new JcaCryptoProvider();
    private final List<String[]> calls = new ArrayList<String[]>();


    public RecordingCryptoProvider() {
        super();
    }


    private void record(final String method, final String algorithm) {
        synchronized (this.calls) {
            this.calls.add(new String[] { method, algorithm });
        }
    }


    /**
     * @param method the method name (see constants).
     * @return the algorithms requested through that method, in order.
     */
    public List<String> getRequestedAlgorithms(final String method) {
        final List<String> result = new ArrayList<String>();
        synchronized (this.calls) {
            for (final String[] call : this.calls) {
                if (call[0].equals(method)) {
                    result.add(call[1]);
                }
            }
        }
        return result;
    }


    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException, NoSuchProviderException {
        record(GET_CIPHER, algorithm);
        return this.delegate.getCipher(algorithm, provider);
    }


    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        record(GET_SECRET_KEY_FACTORY, algorithm);
        return this.delegate.getSecretKeyFactory(algorithm, provider);
    }


    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        record(GET_MESSAGE_DIGEST, algorithm);
        return this.delegate.getMessageDigest(algorithm, provider);
    }


    public SecureRandom getSecureRandom(final String algorithm)
            throws NoSuchAlgorithmException {
        record(GET_SECURE_RANDOM, algorithm);
        return this.delegate.getSecureRandom(algorithm);
    }


    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull) {
        record(CREATE_PBE_PARAMETER_SPEC, null);
        return this.delegate.createPBEParameterSpec(salt, iterations, ivOrNull);
    }


    public Set<String> getAlgorithms(final String serviceType) {
        record(GET_ALGORITHMS, serviceType);
        return this.delegate.getAlgorithms(serviceType);
    }

}
