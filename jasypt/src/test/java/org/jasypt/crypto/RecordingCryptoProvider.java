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
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

/**
 * <p>
 * Test-scope {@link CryptoProvider} that delegates every call to another
 * provider (a {@link JcaCryptoProvider} by default) and records each call:
 * method name, algorithm (or service type) and {@link ProviderRef}. It is
 * used to verify that consumers route their crypto requests through the SPI.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 */
public class RecordingCryptoProvider implements CryptoProvider {

    public static final String GET_CIPHER = "getCipher";
    public static final String GET_SECRET_KEY_FACTORY = "getSecretKeyFactory";
    public static final String GET_MESSAGE_DIGEST = "getMessageDigest";
    public static final String GET_SECURE_RANDOM = "getSecureRandom";
    public static final String CREATE_PBE_PARAMETER_SPEC = "createPBEParameterSpec";
    public static final String GET_ALGORITHMS = "getAlgorithms";


    /**
     * One recorded call.
     */
    public static final class Call {

        private final String method;
        private final String algorithm;
        private final ProviderRef providerRef;
        private volatile String servedBy = null;

        public Call(final String method, final String algorithm, final ProviderRef providerRef) {
            super();
            this.method = method;
            this.algorithm = algorithm;
            this.providerRef = providerRef;
        }

        /*
         * Calls are recorded before delegating (so refused requests are
         * recorded too); the serving provider is set once the delegate
         * has returned.
         */
        void servedBy(final Provider provider) {
            this.servedBy = provider.getName();
        }

        public String getMethod() {
            return this.method;
        }

        /**
         * @return the algorithm, the service type (for getAlgorithms) or
         *         null (for createPBEParameterSpec).
         */
        public String getAlgorithm() {
            return this.algorithm;
        }

        /**
         * @return the name of the JCA provider of the returned Cipher /
         *         SecretKeyFactory / MessageDigest / SecureRandom, or null
         *         (other methods, or the request failed).
         */
        public String getServedBy() {
            return this.servedBy;
        }

        public String toString() {
            return this.method + "(" + this.algorithm + ", " + this.providerRef + ")";
        }

    }


    private final CryptoProvider delegate;
    private final List<Call> calls = Collections.synchronizedList(new ArrayList<Call>());


    public RecordingCryptoProvider() {
        this(new JcaCryptoProvider());
    }


    public RecordingCryptoProvider(final CryptoProvider delegate) {
        super();
        this.delegate = delegate;
    }


    private Call record(final String method, final String algorithm, final ProviderRef providerRef) {
        final Call call = new Call(method, algorithm, providerRef);
        this.calls.add(call);
        return call;
    }


    /**
     * @return a snapshot of all the recorded calls, in order.
     */
    public List<Call> getCalls() {
        synchronized (this.calls) {
            return new ArrayList<Call>(this.calls);
        }
    }


    /**
     * @param method the method name (see constants).
     * @return a snapshot of the recorded calls to that method, in order.
     */
    public List<Call> getCalls(final String method) {
        final List<Call> result = new ArrayList<Call>();
        final Iterator<Call> iter = getCalls().iterator();
        while (iter.hasNext()) {
            final Call call = iter.next();
            if (call.getMethod().equals(method)) {
                result.add(call);
            }
        }
        return result;
    }


    /**
     * @param method the method name (see constants).
     * @return the algorithms requested through that method, in order.
     */
    public List<String> getRequestedAlgorithms(final String method) {
        final List<String> result = new ArrayList<String>();
        final Iterator<Call> iter = getCalls(method).iterator();
        while (iter.hasNext()) {
            result.add(iter.next().getAlgorithm());
        }
        return result;
    }


    /**
     * @param method the method name (see constants).
     * @return the number of recorded calls to that method.
     */
    public int countCalls(final String method) {
        return getCalls(method).size();
    }


    /**
     * Discards all the recorded calls.
     */
    public void clear() {
        this.calls.clear();
    }


    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException,
                   NoSuchProviderException {
        final Call call = record(GET_CIPHER, algorithm, provider);
        final Cipher cipher = this.delegate.getCipher(algorithm, provider);
        call.servedBy(cipher.getProvider());
        return cipher;
    }


    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        final Call call = record(GET_SECRET_KEY_FACTORY, algorithm, provider);
        final SecretKeyFactory factory = this.delegate.getSecretKeyFactory(algorithm, provider);
        call.servedBy(factory.getProvider());
        return factory;
    }


    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        final Call call = record(GET_MESSAGE_DIGEST, algorithm, provider);
        final MessageDigest digest = this.delegate.getMessageDigest(algorithm, provider);
        call.servedBy(digest.getProvider());
        return digest;
    }


    public SecureRandom getSecureRandom(final String algorithm)
            throws NoSuchAlgorithmException {
        final Call call = record(GET_SECURE_RANDOM, algorithm, null);
        final SecureRandom random = this.delegate.getSecureRandom(algorithm);
        call.servedBy(random.getProvider());
        return random;
    }


    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull) {
        record(CREATE_PBE_PARAMETER_SPEC, null, null);
        return this.delegate.createPBEParameterSpec(salt, iterations, ivOrNull);
    }


    public Set<String> getAlgorithms(final String serviceType) {
        record(GET_ALGORITHMS, serviceType, null);
        return this.delegate.getAlgorithms(serviceType);
    }

}
