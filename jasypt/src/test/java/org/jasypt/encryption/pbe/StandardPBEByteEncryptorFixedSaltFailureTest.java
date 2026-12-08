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

import java.util.Arrays;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * With a fixed salt, {@link StandardPBEByteEncryptor} initializes its
 * decryption cipher once. A failed decryption must not leave that cipher in
 * a state that corrupts the next decryption (JDK bug 4501868). This matters
 * in particular for the legacy fallback, where every legacy ciphertext
 * first fails with the primary configuration. All inputs are deterministic.
 */
public class StandardPBEByteEncryptorFixedSaltFailureTest extends PBEEncryptorDelegationTestSupport {

    private static final String SALT = "abcdefgh";
    private static final byte[] MESSAGE = "A message longer than one block".getBytes();
    private static final byte[] OTHER_MESSAGE = "Another message, also > 1 block".getBytes();


    private static StandardPBEByteEncryptor fixedSalt(final String password, final String algorithm) {
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setPassword(password);
        encryptor.setAlgorithm(algorithm);
        encryptor.setSaltGenerator(new StringFixedSaltGenerator(SALT));
        return encryptor;
    }


    public void testDecryptionAfterFailedDecryptionIsCorrect() throws Exception {
        final StandardPBEByteEncryptor encryptor = fixedSalt(PASSWORD, "PBEWithMD5AndDES");
        final byte[] encrypted = encryptor.encrypt(MESSAGE);
        final byte[] wrongKey = fixedSalt("Another password", "PBEWithMD5AndDES").encrypt(MESSAGE);
        for (int i = 0; i < 3; i++) {
            try {
                encryptor.decrypt(wrongKey);
                fail("Decryption with a wrong key should fail for this input");
            } catch (final EncryptionOperationNotPossibleException e) {
                assertNull(e.getMessage());
                assertNull(e.getCause());
            }
            assertTrue(Arrays.equals(MESSAGE, encryptor.decrypt(encrypted)));
        }
    }


    public void testAlternatingLegacyAndPrimaryDecryptions() throws Exception {
        final byte[] legacyEncrypted = fixedSalt(PASSWORD, "PBEWithMD5AndDES").encrypt(OTHER_MESSAGE);
        setSystemProperty(CryptoPolicy.toSystemPropertyName(
                CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_LEGACY), "PBEWithMD5AndDES");
        final StandardPBEByteEncryptor rotated = fixedSalt(PASSWORD, STRONG_ALGORITHM);
        final byte[] encrypted = rotated.encrypt(MESSAGE);
        for (int i = 0; i < 3; i++) {
            assertTrue(Arrays.equals(OTHER_MESSAGE, rotated.decrypt(legacyEncrypted)));
            assertTrue(Arrays.equals(MESSAGE, rotated.decrypt(encrypted)));
        }
    }

}
