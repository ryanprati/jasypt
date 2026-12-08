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
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;


/**
 * Tests that <tt>setCryptoProvider</tt> and <tt>setProfile</tt> on
 * {@link StandardPBEStringEncryptor}, {@link StandardPBEBigIntegerEncryptor}
 * and {@link StandardPBEBigDecimalEncryptor} take effect on the internal
 * {@link StandardPBEByteEncryptor} (and on the clones used by the pooled
 * encryptors).
 */
public class StandardPBEWrapperEncryptorsCryptoProviderTest
        extends PBEEncryptorDelegationTestSupport {


    private static Target[] wrappers() {
        return new Target[] {
                standardString(), standardBigInteger(), standardBigDecimal()
        };
    }


    public void testSetCryptoProviderRoutesAllRequests() throws Exception {
        final Target[] targets = wrappers();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setCryptoProvider(recorder);
            assertRoundTrip(targets[i]);
            assertEquals(targets[i].toString(), 1,
                    recorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
            assertEquals(targets[i].toString(), 2,
                    recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
            assertEquals(targets[i].toString(), 2,
                    recorder.countCalls(RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC));
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_CIPHER,
                    StandardPBEByteEncryptor.DEFAULT_ALGORITHM);
        }
    }


    public void testSetCryptoProviderNullRevertsToGlobalDefault() throws Exception {
        final RecordingCryptoProvider globalRecorder = new RecordingCryptoProvider();
        CryptoProviders.setDefault(globalRecorder);
        final Target[] targets = wrappers();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setCryptoProvider(recorder);
            targets[i].setCryptoProvider(null);
            targets[i].initialize();
            assertEquals(targets[i].toString(), 0, recorder.getCalls().size());
        }
        assertEquals(3, globalRecorder.countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
    }


    public void testSetProfileStrongUsesTripleDes() throws Exception {
        final Target[] targets = wrappers();
        final Target[] plains = wrappers();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
            targets[i].setCryptoProvider(recorder);
            final Object message = targets[i].message();
            final Object encrypted = targets[i].encrypt(message);
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_SECRET_KEY_FACTORY,
                    STRONG_ALGORITHM);
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_CIPHER,
                    STRONG_ALGORITHM);

            // Same output format as an explicit setAlgorithm(...)
            plains[i].setPassword(PASSWORD);
            plains[i].setAlgorithm(STRONG_ALGORITHM);
            assertTrue(targets[i].toString(),
                    plains[i].sameMessage(message, plains[i].decrypt(encrypted)));
        }
    }


    public void testExplicitAlgorithmWinsOverProfile() throws Exception {
        final Target[] targets = wrappers();
        for (int i = 0; i < targets.length; i++) {
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            targets[i].setPassword(PASSWORD);
            targets[i].setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
            targets[i].setAlgorithm("PBEWithMD5AndDES");
            targets[i].setCryptoProvider(recorder);
            targets[i].initialize();
            assertAllCallsUseAlgorithm(recorder, RecordingCryptoProvider.GET_CIPHER,
                    "PBEWithMD5AndDES");
        }
    }


    public void testSetProfileRejectsInvalidNames() throws Exception {
        final Target[] targets = wrappers();
        final String[] invalid = {
                null, "", "pbe.doesnotexist", CryptoPolicy.PROFILE_DIGEST_DEFAULT
        };
        for (int i = 0; i < targets.length; i++) {
            for (int j = 0; j < invalid.length; j++) {
                try {
                    targets[i].setProfile(invalid[j]);
                    fail(targets[i] + ": accepted profile " + invalid[j]);
                } catch (final IllegalArgumentException expected) {
                    // expected
                }
            }
        }
    }


    public void testAlreadyInitialized() throws Exception {
        final Target[] targets = wrappers();
        for (int i = 0; i < targets.length; i++) {
            targets[i].setPassword(PASSWORD);
            targets[i].initialize();
            assertAlreadyInitialized(targets[i]);
        }
    }


    public void testClonesKeepCryptoProviderAndProfile() throws Exception {
        final RecordingCryptoProvider stringRecorder = new RecordingCryptoProvider();
        final StandardPBEStringEncryptor stringEncryptor = new StandardPBEStringEncryptor();
        stringEncryptor.setPassword(PASSWORD);
        stringEncryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        stringEncryptor.setCryptoProvider(stringRecorder);
        final StandardPBEStringEncryptor[] stringClones =
            stringEncryptor.cloneAndInitializeEncryptor(3);

        final RecordingCryptoProvider bigIntegerRecorder = new RecordingCryptoProvider();
        final StandardPBEBigIntegerEncryptor bigIntegerEncryptor = new StandardPBEBigIntegerEncryptor();
        bigIntegerEncryptor.setPassword(PASSWORD);
        bigIntegerEncryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        bigIntegerEncryptor.setCryptoProvider(bigIntegerRecorder);
        final StandardPBEBigIntegerEncryptor[] bigIntegerClones =
            bigIntegerEncryptor.cloneAndInitializeEncryptor(3);

        final RecordingCryptoProvider bigDecimalRecorder = new RecordingCryptoProvider();
        final StandardPBEBigDecimalEncryptor bigDecimalEncryptor = new StandardPBEBigDecimalEncryptor();
        bigDecimalEncryptor.setPassword(PASSWORD);
        bigDecimalEncryptor.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
        bigDecimalEncryptor.setCryptoProvider(bigDecimalRecorder);
        final StandardPBEBigDecimalEncryptor[] bigDecimalClones =
            bigDecimalEncryptor.cloneAndInitializeEncryptor(3);

        for (int i = 1; i < 3; i++) {
            stringClones[i].initialize();
            bigIntegerClones[i].initialize();
            bigDecimalClones[i].initialize();
        }
        final RecordingCryptoProvider[] recorders = {
                stringRecorder, bigIntegerRecorder, bigDecimalRecorder
        };
        for (int i = 0; i < recorders.length; i++) {
            assertEquals(3, recorders[i].countCalls(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY));
            assertAllCallsUseAlgorithm(recorders[i], RecordingCryptoProvider.GET_CIPHER,
                    STRONG_ALGORITHM);
        }
    }

}
