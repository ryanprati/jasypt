/*
 * =============================================================================
 * 
 *   Copyright (c) 2019, The JASYPT team (http://www.jasypt.org)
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
package org.jasypt.util.numeric;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;

import java.math.BigDecimal;


/**
 * <p>
 * Utility class for easily performing normal-strength encryption of 
 * BigDecimal objects.
 * </p>
 * <p>
 * This class internally holds a {@link StandardPBEBigDecimalEncryptor} 
 * configured by the {@link CryptoPolicy} profile <tt>pbe.aes256</tt>
 * ({@link CryptoPolicy#PROFILE_PBE_AES256}), whose built-in values are the ones this
 * class has always used:
 * <ul>
 *   <li>Algorithm: <tt>PBEWithHMACSHA512AndAES_256</tt>.</li>
 *   <li>Key obtention iterations: <tt>1000</tt>.</li>
 *   <li>IV generator: <tt>random</tt>, IV size: <tt>16</tt> bytes.</li>
 * </ul>
 * </p>
 * <p>
 * These values can be overridden with the system properties
 * <tt>jasypt.crypto.pbe.aes256.&lt;key&gt;</tt> (for example
 * <tt>jasypt.crypto.pbe.aes256.iterations</tt>), the environment variables
 * <tt>JASYPT_CRYPTO_PBE_AES256_&lt;KEY&gt;</tt> or the
 * <tt>jasypt-crypto.properties</tt> file (see {@link CryptoPolicy}).
 * </p>
 * <p>
 * The required steps to use it are:
 * <ol>
 *   <li>Create an instance (using <tt>new</tt>).</li>
 *   <li>Set a password (using <tt>{@link #setPassword(String)}</tt> or
 *       <tt>{@link #setPasswordCharArray(char[])}</tt>).</li>
 *   <li>Perform the desired <tt>{@link #encrypt(BigDecimal)}</tt> or 
 *       <tt>{@link #decrypt(BigDecimal)}</tt> operations.</li> 
 * </ol> 
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 * 
 * @since 1.9.3
 * 
 * @author Hoki Torres
 * 
 */
public final class AES256DecimalNumberEncryptor implements DecimalNumberEncryptor {


    // The internal encryptor
    private final StandardPBEBigDecimalEncryptor encryptor;


    /**
     * Creates a new instance of <tt>StrongDecimalNumberEncryptor</tt>.
     */
    public AES256DecimalNumberEncryptor() {
        super();
        this.encryptor = new StandardPBEBigDecimalEncryptor();
        this.encryptor.setProfile(CryptoPolicy.PROFILE_PBE_AES256);
    }

    
    /**
     * Sets a password.
     * 
     * @param password the password to be set.
     */
    public void setPassword(final String password) {
        this.encryptor.setPassword(password);
    }

    
    /**
     * Sets a password, as a char[].
     *
     * @param password the password to be set.
     */
    public void setPasswordCharArray(final char[] password) {
        this.encryptor.setPasswordCharArray(password);
    }


    /**
     * Encrypts a number
     * 
     * @param number the number to be encrypted.
     * @see StandardPBEBigDecimalEncryptor#encrypt(BigDecimal)
     */
    public BigDecimal encrypt(final BigDecimal number) {
        return this.encryptor.encrypt(number);
    }
    
    
    /**
     * Decrypts a number.
     * 
     * @param encryptedNumber the number to be decrypted.
     * @see StandardPBEBigDecimalEncryptor#decrypt(BigDecimal)
     */
    public BigDecimal decrypt(final BigDecimal encryptedNumber) {
        return this.encryptor.decrypt(encryptedNumber);
    }

}
