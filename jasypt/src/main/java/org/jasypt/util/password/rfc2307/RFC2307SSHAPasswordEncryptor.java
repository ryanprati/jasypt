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
package org.jasypt.util.password.rfc2307;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.util.password.PasswordEncryptor;

/**
 * <p>
 * Utility class for easily performing password digesting and checking
 * according to {SSHA}, a password encryption scheme defined in RFC2307
 * and commonly found in LDAP systems.
 * </p>
 * <p>
 * This class internally holds a {@link StandardStringDigester} 
 * configured by the <i>format-bound</i> {@link CryptoPolicy} profile
 * <tt>password.rfc2307.ssha</tt> ({@link CryptoPolicy#PROFILE_PASSWORD_RFC2307_SSHA})
 * and configured this way:
 * <ul>
 *   <li>Algorithm: <tt>SHA-1</tt>.</li>
 *   <li>Salt size: <tt>8 bytes</tt> (configurable with {@link #setSaltSizeBytes(int)}).</li>
 *   <li>Iterations: <tt>1</tt> (no hash iteration).</li>
 *   <li>Prefix: <tt>{SSHA}</tt>.</li>
 *   <li>Invert position of salt in message before digesting: <tt>true</tt>.</li>
 *   <li>Invert position of plain salt in encryption results: <tt>true</tt>.</li>
 *   <li>Use lenient salt size check: <tt>true</tt>.</li>.
 * </ul>
 * </p>
 * <p>
 * <b>Format-bound profile:</b> the <tt>{SSHA}</tt> prefix promises the
 * algorithm, iteration count, salt size and Base64 output listed above, so
 * the <tt>algorithm</tt>, <tt>iterations</tt>, <tt>saltSizeBytes</tt> and
 * <tt>outputType</tt> of profile <tt>password.rfc2307.ssha</tt> cannot be
 * overridden through the system properties
 * <tt>jasypt.crypto.password.rfc2307.ssha.&lt;key&gt;</tt>, the environment
 * variables <tt>JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_&lt;KEY&gt;</tt> or the
 * <tt>jasypt-crypto.properties</tt> file: configuring a value that differs
 * from the built-in one makes the first {@link #encryptPassword(String)} or
 * {@link #checkPassword(String, String)} call throw an
 * {@link org.jasypt.exceptions.EncryptionInitializationException}
 * (configuring the built-in value is accepted). Only the crypto provider
 * serving the <tt>MessageDigest</tt> can be swapped, through the global
 * default ({@link org.jasypt.crypto.CryptoProviders}); the profile's
 * <tt>legacy</tt> list, which only affects
 * {@link #checkPassword(String, String)}, is not format-bound. The programmatic
 * setters {@link #setSaltSizeBytes(int)} and
 * {@link #setStringOutputType(String)} keep working as in previous
 * versions, but any value other than the default produces output that does
 * not follow RFC2307, at the caller's own risk (the policy check above is
 * performed whether these setters are used or not).
 * </p>
 * <p>
 * This class is <i>thread-safe</i>
 * </p>
 * 
 * @since 1.7
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public final class RFC2307SSHAPasswordEncryptor implements PasswordEncryptor {

    // The internal digester used
    private final StandardStringDigester digester;
    
    
    /**
     * Creates a new instance of <tt>RFC2307OpenLDAPSSHAPasswordEncryptor</tt>
     *
     */
    public RFC2307SSHAPasswordEncryptor() {
        super();
        this.digester = new StandardStringDigester();
        this.digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_RFC2307_SSHA);
        this.digester.setPrefix("{SSHA}");
        this.digester.setInvertPositionOfSaltInMessageBeforeDigesting(true);
        this.digester.setInvertPositionOfPlainSaltInEncryptionResults(true);
        this.digester.setUseLenientSaltSizeCheck(true);
    }

    
    /**
     * <p>
     * Sets the size (in bytes) of the salt to be used. 
     * </p>
     * <p>
     * Default is 8.
     * </p>
     * 
     * @param saltSizeBytes the salt size in bytes
     */
    public void setSaltSizeBytes(final int saltSizeBytes) {
        this.digester.setSaltSizeBytes(saltSizeBytes);
    }

    
    /**
     * <p>
     * Sets the the form in which String output
     * will be encoded. Available encoding types are:
     * </p>
     * <ul>
     *   <li><tt><b>base64</b></tt> (default)</li>
     *   <li><tt><b>hexadecimal</b></tt></li>
     * </ul>
     * 
     * @param stringOutputType the string output type.
     */
    public void setStringOutputType(final String stringOutputType) {
        this.digester.setStringOutputType(stringOutputType);
    }
    
    
    /**
     * Encrypts (digests) a password.
     * 
     * @param password the password to be encrypted.
     * @return the resulting digest.
     * @see StandardStringDigester#digest(String)
     */
    public String encryptPassword(final String password) {
        return this.digester.digest(password);
    }

    
    /**
     * <p>
     * Checks an unencrypted (plain) password against an encrypted one
     * (a digest) to see if they match.
     * </p>
     * <p>
     * This password encryptor expects encrypted passwords being matched to
     * include the "{SSHA}" prefix, and will fail if not.
     * </p>
     * 
     * @param plainPassword the plain password to check.
     * @param encryptedPassword the digest against which to check the password.
     * @return true if passwords match, false if not.
     * @see StandardStringDigester#matches(String, String)
     */
    public boolean checkPassword(final String plainPassword, 
            final String encryptedPassword) {
        return this.digester.matches(plainPassword, encryptedPassword);
    }
 
    
    
}
