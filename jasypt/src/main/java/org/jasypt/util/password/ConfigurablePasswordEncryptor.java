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
package org.jasypt.util.password;

import java.security.Provider;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.config.DigesterConfig;
import org.jasypt.exceptions.AlreadyInitializedException;

/**
 * <p>
 * Utility class for easily performing password digesting and checking.
 * </p>
 * <p>
 * This class internally holds a {@link StandardStringDigester}
 * which can be configured by the user by optionally choosing the algorithm 
 * to be used, the output format (BASE64 or hexadecimal) the mechanism of 
 * encryption (plain digests vs. use of random salt
 * and iteration count (default)) and even use a {@link DigesterConfig} object for
 * more advanced configuration.
 * </p>
 * <p>
 * The results obtained when encoding with this class are encoded in
 * BASE64 form.
 * </p>
 * <p>
 * The defaults of the internal digester come from the {@link CryptoPolicy}
 * profile <tt>password.configurable</tt>
 * ({@link CryptoPolicy#PROFILE_PASSWORD_CONFIGURABLE}), whose built-in values
 * are the ones this class has always used:
 * <ul>
 *   <li>Algorithm: <tt>MD5</tt>.</li>
 *   <li>Salt size: <tt>8 bytes</tt>.</li>
 *   <li>Iterations: <tt>1000</tt>.</li>
 *   <li>Output type: <tt>base64</tt>.</li>
 * </ul>
 * These defaults can be overridden with the system properties
 * <tt>jasypt.crypto.password.configurable.&lt;key&gt;</tt> (for example
 * <tt>jasypt.crypto.password.configurable.iterations</tt>), the environment
 * variables <tt>JASYPT_CRYPTO_PASSWORD_CONFIGURABLE_&lt;KEY&gt;</tt> or the
 * <tt>jasypt-crypto.properties</tt> file (see {@link CryptoPolicy}). They
 * are resolved when the first password is encrypted or checked, and only
 * apply to what was not configured with the <tt>setX()</tt> methods or the
 * {@link DigesterConfig} object, which always win over the profile. The
 * profile never overrides {@link #setPlainDigest(boolean) setPlainDigest(true)}
 * (1 iteration, no salt).
 * </p>
 * <p>
 * The required steps to use it are:
 * <ol>
 *   <li>Create an instance (using <tt>new</tt>).</li>
 *   <li>Configure if needed with the <tt>setX()</tt> methods.</li>
 *   <li>Perform the desired <tt>{@link #encryptPassword(String)}</tt> or 
 *       <tt>{@link #checkPassword(String, String)}</tt> 
 *       operations.</li> 
 * </ol> 
 * </p>
 * <p>
 * This class is <i>thread-safe</i>
 * </p>
 * 
 * @since 1.2
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public final class ConfigurablePasswordEncryptor implements PasswordEncryptor {

    // The internal digester used
    private final StandardStringDigester digester;

    // Plain-digest toggle, applied to the digester right before its first use
    private boolean plainDigest = false;
    private boolean plainDigestApplied = false;
    
    
    /**
     * Creates a new instance of <tt>ConfigurablePasswordEncryptor</tt>
     *
     */
    public ConfigurablePasswordEncryptor() {
        super();
        this.digester = new StandardStringDigester();
        this.digester.setProfile(CryptoPolicy.PROFILE_PASSWORD_CONFIGURABLE);
    }


    /**
     * Lets the user configure this encryptor with a {@link DigesterConfig}
     * object, like if he/she were using a {@link StandardStringDigester} object
     * directly.
     * 
     * @param config the DigesterConfig object to be set for configuration.
     * @see StandardStringDigester#setConfig(DigesterConfig)
     */
    public void setConfig(final DigesterConfig config) {
        this.digester.setConfig(config);
    }


    /**
     * <p>
     * Sets the algorithm to be used for digesting, like <tt>MD5</tt> 
     * or <tt>SHA-1</tt>.
     * </p>
     * <p>
     * This algorithm has to be supported by your security infrastructure, and
     * it should be allowed as an algorithm for creating
     * java.security.MessageDigest instances.
     * </p>
     * <p>
     * If you are specifying a security provider with {@link #setProvider(Provider)} or
     * {@link #setProviderName(String)}, this algorithm should be
     * supported by your specified provider.
     * </p>
     * <p>
     * If you are not specifying a provider, you will be able to use those
     * algorithms provided by the default security provider of your JVM vendor.
     * For valid names in the Sun JVM, see <a target="_blank" 
     *         href="http://java.sun.com/j2se/1.5.0/docs/guide/security/CryptoSpec.html#AppA">Java 
     *         Cryptography Architecture API Specification & 
     *         Reference</a>.
     * </p>
     * 
     * @param algorithm the name of the algorithm to be used.
     * @see StandardStringDigester#setAlgorithm(String)
     */
    public void setAlgorithm(final String algorithm) {
        this.digester.setAlgorithm(algorithm);
    }
    
    
    /**
     * <p>
     * Sets the name of the security provider to be asked for the
     * digest algorithm. This security provider has to be registered beforehand
     * at the JVM security framework. 
     * </p>
     * <p>
     * The provider can also be set with the {@link #setProvider(Provider)}
     * method, in which case it will not be necessary neither registering
     * the provider beforehand,
     * nor calling this {@link #setProviderName(String)} method to specify
     * a provider name.
     * </p>
     * <p>
     * Note that a call to {@link #setProvider(Provider)} overrides any value 
     * set by this method.
     * </p>
     * <p>
     * If no provider name / provider is explicitly set, the default JVM
     * provider will be used.
     * </p>
     * 
     * @since 1.3
     * 
     * @param providerName the name of the security provider to be asked
     *                     for the digest algorithm.
     * @throws AlreadyInitializedException if it has already been initialized,
     *         this is, if {@link #encryptPassword(String)} or
     *         {@link #checkPassword(String, String)} have been called at least
     *         once.
     */
    public void setProviderName(final String providerName) {
        this.digester.setProviderName(providerName);
    }
    
    
    /**
     * <p>
     * Sets the security provider to be asked for the digest algorithm.
     * The provider does not have to be registered at the security 
     * infrastructure beforehand, and its being used here will not result in
     * it being registered.
     * </p>
     * <p>
     * If this method is called, calling {@link #setProviderName(String)}
     * becomes unnecessary.
     * </p>
     * <p>
     * If no provider name / provider is explicitly set, the default JVM
     * provider will be used.
     * </p>
     * 
     * @since 1.3
     * 
     * @param provider the provider to be asked for the chosen algorithm
     * @throws AlreadyInitializedException if it has already been initialized,
     *         this is, if {@link #encryptPassword(String)} or
     *         {@link #checkPassword(String, String)} have been called at least
     *         once.
     */
    public void setProvider(final Provider provider) {
        this.digester.setProvider(provider);
    }
    

    /**
     * Lets the user specify if he/she wants a plain digest used as an
     * encryption mechanism (no salt or iterations, as with 
     * {@link java.security.MessageDigest}), or rather use the
     * jasypt's usual stronger mechanism for password encryption (based
     * on the use of a salt and the iteration of the hash function).
     * 
     * <p>
     * The toggle is applied when the first password is encrypted or checked:
     * </p>
     * <ul>
     *   <li><tt>true</tt>: 1 iteration and no salt, explicitly set on the
     *       internal digester, so it wins over the
     *       <tt>password.configurable</tt> profile and over a
     *       {@link DigesterConfig} object.</li>
     *   <li><tt>false</tt> (default): no explicit value is set, so the
     *       iterations and salt size come from a {@link DigesterConfig}
     *       object if set, or else from the <tt>password.configurable</tt>
     *       profile resolved at initialization (built-in values: 1000
     *       iterations and 8 bytes, the values used by previous
     *       versions).</li>
     * </ul>
     * 
     * @param plainDigest true for using plain digests, false for the strong
     *        salt and iteration count based mechanism.
     * @throws AlreadyInitializedException if it has already been initialized,
     *         this is, if {@link #encryptPassword(String)} or
     *         {@link #checkPassword(String, String)} have been called at least
     *         once.
     */
    public synchronized void setPlainDigest(final boolean plainDigest) {
        if (this.digester.isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.plainDigest = plainDigest;
    }


    /*
     * Applies setPlainDigest(true) to the internal digester before its
     * first use. With plainDigest false nothing is set, so the config
     * object and the password.configurable profile fill the iterations
     * and salt size when the digester initializes.
     */
    private synchronized void applyPlainDigest() {
        if (!this.plainDigestApplied) {
            if (this.plainDigest && !this.digester.isInitialized()) {
                this.digester.setIterations(1);
                this.digester.setSaltSizeBytes(0);
            }
            this.plainDigestApplied = true;
        }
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
     * @since 1.3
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
        applyPlainDigest();
        return this.digester.digest(password);
    }

    
    /**
     * Checks an unencrypted (plain) password against an encrypted one
     * (a digest) to see if they match.
     * 
     * @param plainPassword the plain password to check.
     * @param encryptedPassword the digest against which to check the password.
     * @return true if passwords match, false if not.
     * @see StandardStringDigester#matches(String, String)
     */
    public boolean checkPassword(final String plainPassword, 
            final String encryptedPassword) {
        applyPlainDigest();
        return this.digester.matches(plainPassword, encryptedPassword);
    }
    
}
