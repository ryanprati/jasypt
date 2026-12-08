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
package org.jasypt.encryption.pbe;

import java.math.BigDecimal;
import java.math.BigInteger;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;


/**
 * Tests that <tt>setCryptoProvider</tt> and <tt>setProfile</tt> on
 * {@link PooledPBEByteEncryptor}, {@link PooledPBEStringEncryptor},
 * {@link PooledPBEBigIntegerEncryptor} and {@link PooledPBEBigDecimalEncryptor}
 * apply to every encryptor in the pool.
 */
public class PooledPBEEncryptorsCryptoProviderTest
        extends PBEEncryptorDelegationTestSupport {

    private static final int POOL_SIZE = 4;


    private static Target pooledByte() {
        final PooledPBEByteEncryptor e = new PooledPBEByteEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEByteEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A byte message".getBytes(); }
            Object encrypt(final Object m) { return e.encrypt((byte[]) m); }
            Object decrypt(final Object m) { return e.decrypt((byte[]) m); }
        };
    }


    private static Target pooledString() {
        final PooledPBEStringEncryptor e = new PooledPBEStringEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEStringEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A string message"; }
            Object encrypt(final Object m) { return e.encrypt((String) m); }
            Object decrypt(final Object m) { return e.decrypt((String) m); }
        };
    }


    private static Target pooledBigInteger() {
        final PooledPBEBigIntegerEncryptor e = new PooledPBEBigIntegerEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEBigIntegerEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigInteger("-12345678901234567890"); }
            Object encrypt(final Object m) { return e.encrypt((BigInteger) m); }
            Object decrypt(final Object m) { return e.decrypt((BigInteger) m); }
        };
    }


    private static Target pooledBigDecimal() {
        final PooledPBEBigDecimalEncryptor e = new PooledPBEBigDecimalEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEBigDecimalEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigDecimal("-1234567890.0987654321"); }
            Object encrypt(final Object m) { return e.encrypt((BigDecimal) m); }
            Object decrypt(final Object m) { return e.decrypt((BigDecimal) m); }
        };
    }


    private static Target[] pooled() {
        return new Target[] {
                pooledByte(), pooledString(), pooledBigInteger(), pooledBigDecimal()
        };
    }


    private static Target[] standards() {
        return new Target[] {
                standardByte(), standardString(), standardBigInteger(), standardBigDecimal()
        };
    }


    public void testEveryPoolMemberUsesCryptoProviderAndProfile() throws Exception {
        final Target[] targets = pooled();
        final Target[] plains = standards();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
            targets[i].setCryptoProvider(recorder);

            plains[i].setPassword(PASSWORD);
            plains[i].setAlgorithm(STRONG_ALGORITHM);

            // Round robin: POOL_SIZE encryptions use (and initialize) every member
            for (int j = 0; j < POOL_SIZE; j++) {
                final Object message = targets[i].message();
                final Object encrypted = targets[i].encrypt(message);
                assertTrue(targets[i].toString(),
                        plains[i].sameMessage(message, plains[i].decrypt(encrypted)));
            }

            assertEquals(targets[i].toString(), POOL_SIZE,
                    recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
            assertEquals(targets[i].toString(), 2 * POOL_SIZE,
                    recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
            assertEquals(targets[i].toString(), POOL_SIZE,
                    recorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_SECRET_KEY_FACTORY,
                    STRONG_ALGORITHM);
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_CIPHER,
                    STRONG_ALGORITHM);

            assertRoundTrip(targets[i]);
        }
    }


    public void testSetCryptoProviderNullUsesNoExplicitProvider() throws Exception {
        final Target[] targets = pooled();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setCryptoProvider(recorder);
            targets[i].setCryptoProvider(null);
            assertRoundTrip(targets[i]);
            assertEquals(targets[i].toString(), 0, recorder.getCalls().size());
        }
    }


    public void testSetProfileRejectsNonPbeProfile() throws Exception {
        final Target[] targets = pooled();
        for (int i = 0; i < targets.length; i++) {
            try {
                targets[i].setProfile(CryptoPolicy.PROFILE_DIGEST_DEFAULT);
                fail(targets[i] + ": accepted a digest profile");
            } catch (final IllegalArgumentException expected) {
                // expected
            }
        }
    }


    public void testAlreadyInitialized() throws Exception {
        final Target[] targets = pooled();
        for (int i = 0; i < targets.length; i++) {
            targets[i].setPassword(PASSWORD);
            targets[i].initialize();
            assertAlreadyInitialized(targets[i]);
        }
    }

}
