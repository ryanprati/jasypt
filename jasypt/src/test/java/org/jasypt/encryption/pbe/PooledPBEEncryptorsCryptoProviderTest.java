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

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.RecordingCryptoProvider;


/**
 * Tests that <tt>setCryptoProvider</tt> and <tt>setProfile</tt> on
 * {@link PooledPBEByteEncryptor}, {@link PooledPBEStringEncryptor},
 * {@link PooledPBEBigIntegerEncryptor} and {@link PooledPBEBigDecimalEncryptor}
 * apply to every encryptor in the pool.
 */
public class PooledPBEEncryptorsCryptoProviderTest
        extends PBEEncryptorDelegationTestSupport {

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
