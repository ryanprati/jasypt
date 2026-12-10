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

import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Provider;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.jasypt.commons.CommonUtils;
import org.jasypt.crypto.AlgorithmProfile;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.ProviderRef;
import org.jasypt.encryption.pbe.config.CryptoProviderAwarePBEConfig;
import org.jasypt.encryption.pbe.config.PBECleanablePasswordConfig;
import org.jasypt.encryption.pbe.config.PBEConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.NoIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.normalization.Normalizer;
import org.jasypt.salt.FixedSaltGenerator;
import org.jasypt.salt.RandomSaltGenerator;
import org.jasypt.salt.SaltGenerator;

/**
 * <p>
 * Standard implementation of the {@link PBEByteEncryptor} interface.
 * This class lets the user specify the algorithm, provider and
 * the initialization vector (IV) generator to be used for
 * encryption, the password to use,
 * the number of hashing iterations and the salt generator
 * that will be applied for obtaining the encryption key.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 * <p>
 * <br/><b><u>Configuration</u></b>
 * </p>
 * <p>
 * The algorithm, provider, IV generator, password, key-obtention iterations,
 * salt generator and crypto provider can take values in any of these ways:
 * <ul>
 *   <li>Using its default values (except for password).</li>
 *   <li>Setting a <tt>{@link org.jasypt.encryption.pbe.config.PBEConfig}</tt> 
 *       object which provides new 
 *       configuration values.</li>
 *   <li>Calling the corresponding <tt>setAlgorithm(...)</tt>, 
 *       <tt>setProvider(...)</tt>, <tt>setProviderName(...)</tt>,
 *       <tt>setIvGenerator(...)</tt>,
 *       <tt>setPassword(...)</tt>, <tt>setKeyObtentionIterations(...)</tt>,
 *       <tt>setSaltGenerator(...)</tt> or <tt>setCryptoProvider(...)</tt>
 *       methods.</li>
 * </ul>
 * And the actual values to be used for initialization will be established
 * by applying the following priorities:
 * <ol>
 *   <li>First, the default values are considered (except for password).
 *       Since 1.9.4, the defaults for algorithm, key-obtention iterations,
 *       salt and IV sizes and IV generator come from a {@link CryptoPolicy}
 *       profile, resolved when the encryptor is initialized: <tt>pbe.default</tt>
 *       unless another <tt>pbe.*</tt> profile is selected with
 *       {@link #setProfile(String)}. Profile values are looked up in system
 *       properties (<tt>jasypt.crypto.&lt;profile&gt;.&lt;key&gt;</tt>), then
 *       environment variables, then the <tt>jasypt-crypto.properties</tt>
 *       file, then the built-in values (the <tt>DEFAULT_*</tt> constants of
 *       this class for <tt>pbe.default</tt>). The default salt generator is
 *       a {@link RandomSaltGenerator}; the default IV generator is a
 *       {@link NoIvGenerator} or a {@link RandomIvGenerator} depending on
 *       the profile's <tt>ivGenerator</tt> key (<tt>none</tt> /
 *       <tt>random</tt>). The default crypto provider is
 *       {@link CryptoProviders#getDefault()}.</li>
 *   <li>Then, if a <tt>{@link org.jasypt.encryption.pbe.config.PBEConfig}</tt> 
 *       object has been set with
 *       <tt>setConfig(...)</tt>, the non-null values returned by its
 *       <tt>getX()</tt> methods override the default values (the crypto
 *       provider is only taken from configs implementing
 *       {@link CryptoProviderAwarePBEConfig}).</li>
 *   <li>Finally, if the corresponding <tt>setX(...)</tt> method has been called
 *       on the encryptor itself for any of the configuration parameters, the 
 *       values set by these calls override all of the above.</li>
 * </ol>
 * </p>
 * <p>
 * <br/><b><u>Legacy decryption fallback</u></b>
 * </p>
 * <p>
 * Since 1.9.4, the profile's <tt>legacy</tt> key (a comma-separated list of
 * <tt>algorithm[:iterations[:ivGenerator]]</tt> entries, empty by default)
 * allows algorithm rotation: <tt>decrypt(...)</tt> first tries the primary
 * configuration and, only if it fails with an
 * {@link EncryptionOperationNotPossibleException}, tries each legacy entry
 * in order, with the same password, salt generator, IV generator, security
 * provider and crypto provider (and the entry's iteration count, or the
 * primary one if the entry has none or an empty one). If every attempt
 * fails, the original exception is thrown. With an empty list the
 * decryption code path is unchanged. <tt>encrypt(...)</tt> always uses the
 * primary configuration.
 * </p>
 * <p>
 * An entry's optional <tt>ivGenerator</tt> component (<tt>none</tt> or
 * <tt>random</tt>) replaces, for that entry only, the IV generator of the
 * primary configuration with a {@link NoIvGenerator} or a
 * {@link RandomIvGenerator} (driven by the <tt>random.iv</tt> profile and
 * the same crypto provider, like the default one). It is needed when the
 * rotation changes the IV layout: for example, after rotating to
 * <tt>PBEWithHMACSHA512AndAES_256</tt> with <tt>ivGenerator=random</tt>,
 * data encrypted with the built-in <tt>PBEWithMD5AndDES</tt> (no IV) is
 * decrypted by the entry <tt>PBEWithMD5AndDES::none</tt>, while the entry
 * <tt>PBEWithMD5AndDES</tt> would read part of it as an IV. The
 * <tt>SecureRandom</tt> of a <tt>random</tt> entry is obtained when this
 * encryptor is initialized, so an unavailable <tt>random.iv</tt> algorithm
 * makes initialization fail, as for a primary <tt>ivGenerator=random</tt>.
 * </p>
 * <p>
 * Password retention: legacy encryptors are initialized lazily (on their
 * first use in a decryption fallback), so until then each of them keeps its
 * own copy of the password as a <tt>char[]</tt>. This only applies when the
 * legacy list is not empty; with an empty list the internal password copy
 * is cleaned during initialization, as before.
 * </p>
 * <p>
 * Since 1.9.4, the <tt>SecretKeyFactory</tt>, the <tt>Cipher</tt> objects
 * and the PBE parameter specs are obtained through the {@link CryptoProvider}
 * SPI (the configured security provider / provider name are passed to it as
 * a {@link ProviderRef}). The crypto provider and the profile are consulted
 * only during initialization.
 * </p>
 * 
 * <p>
 * <br/><b><u>Initialization</u></b>
 * </p>
 * <p>
 * Before it is ready to encrypt, an object of this class has to be
 * <i>initialized</i>. Initialization happens:
 * <ul>
 *   <li>When <tt>initialize()</tt> is called.</li>
 *   <li>When <tt>encrypt(...)</tt> or <tt>decrypt(...)</tt> are called for the
 *       first time, if <tt>initialize()</tt> has not been called before.</li>
 * </ul>
 * Once an encryptor has been initialized, trying to
 * change its configuration will
 * result in an <tt>AlreadyInitializedException</tt> being thrown.
 * </p>
 * 
 * <p>
 * <br/><b><u>Usage</u></b>
 * </p>
 * <p>
 * An encryptor may be used for:
 * <ul>
 *   <li><i>Encrypting messages</i>, by calling the <tt>encrypt(...)</tt> method.</li>
 *   <li><i>Decrypting messages</i>, by calling the <tt>decrypt(...)</tt> method.</li> 
 * </ul>
 * <b>If a random salt generator is used, two encryption results for 
 * the same message will always be different
 * (except in the case of random salt coincidence)</b>. This may enforce
 * security by difficulting brute force attacks on sets of data at a time
 * and forcing attackers to perform a brute force attack on each separate
 * piece of encrypted data.
 * The same applies when a random IV generator is used.
 * </p>
 * <p>     
 * To learn more about the mechanisms involved in encryption, read
 * <a href="http://www.rsasecurity.com/rsalabs/node.asp?id=2127" 
 * target="_blank">PKCS &#035;5: Password-Based Cryptography Standard</a>.
 * </p>
 * 
 * @since 1.0
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public final class StandardPBEByteEncryptor implements PBEByteCleanablePasswordEncryptor {


    /**
     * The default algorithm to be used if none specified: PBEWithMD5AndDES.
     * Since 1.9.4 this is the built-in default of profile <tt>pbe.default</tt>
     * (key <tt>algorithm</tt>); the effective default is resolved through
     * {@link CryptoPolicy} at initialization time.
     */
    public static final String DEFAULT_ALGORITHM = "PBEWithMD5AndDES";

    /**
     * The default number of hashing iterations applied for obtaining the
     * encryption key from the specified password, set to 1000. 
     * Since 1.9.4 this is the built-in default of profile <tt>pbe.default</tt>
     * (key <tt>iterations</tt>); the effective default is resolved through
     * {@link CryptoPolicy} at initialization time.
     */
    public static final int DEFAULT_KEY_OBTENTION_ITERATIONS = 1000;

    /**
     * The default salt size, only used if the chosen encryption algorithm
     * is not a block algorithm and thus block size cannot be used as salt size. 
     * Since 1.9.4 this is the built-in default of profile <tt>pbe.default</tt>
     * (key <tt>saltSizeBytes</tt>); the effective default is resolved through
     * {@link CryptoPolicy} at initialization time.
     */
    public static final int DEFAULT_SALT_SIZE_BYTES = 8;

    /**
     * The default IV size, only used if the chosen encryption algorithm
     * is not a block algorithm and thus block size cannot be used as IV size.
     * Since 1.9.4 this is the built-in default of profile <tt>pbe.default</tt>
     * (key <tt>ivSizeBytes</tt>); the effective default is resolved through
     * {@link CryptoPolicy} at initialization time.
     */
    public static final int DEFAULT_IV_SIZE_BYTES = 16;


    // Algorithm (and provider-related info) for Password Based Encoding.
    private String algorithm = DEFAULT_ALGORITHM;
    private String providerName = null;
    private Provider provider = null;
    
    // Password to be applied. This will NOT have a default value. If none
    // is set during configuration, an exception will be thrown.
    private char[] password = null;
    
    // Number of hashing iterations to be applied for obtaining the encryption
    // key from the specified password.
    private int keyObtentionIterations = DEFAULT_KEY_OBTENTION_ITERATIONS;
    
    // SaltGenerator to be used. Initialization of a salt generator is costly,
    // and so default value will be applied only in initialize(), if it finally
    // becomes necessary.
    private SaltGenerator saltGenerator = null;

    // Size in bytes of the salt to be used for obtaining the
    // encryption key. This size will depend on the PBE algorithm being used,
    // and it will be set to the size of the block for the specific
    // chosen algorithm (if the algorithm is not a block algorithm, the 
    // default value will be used).
    private int saltSizeBytes = DEFAULT_SALT_SIZE_BYTES;

    // IvGenerator to be used. Initialization of a IV generator is costly,
    // and so default value will be applied only in initialize(), if it finally
    // becomes necessary.
    private IvGenerator ivGenerator = null;

    // Size in bytes of the IV. This size will depend on the PBE algorithm
    // being used, and it will be set to the size of the block for the specific
    // chosen algorithm (if the algorithm is not a block algorithm, the
    // default value will be used).
    private int ivSizeBytes = DEFAULT_IV_SIZE_BYTES;


    // Name of the CryptoPolicy profile providing the default values (lowest
    // precedence layer). Resolved in initialize().
    private String profileName = CryptoPolicy.PROFILE_PBE_DEFAULT;

    // CryptoProvider used for obtaining the SecretKeyFactory, the Ciphers and
    // the PBE parameter specs. Set explicitly with setCryptoProvider() or
    // resolved in initialize() (config, then CryptoProviders.getDefault()).
    private CryptoProvider cryptoProvider = null;

    // Legacy algorithms tried on decryption failure (profile 'legacy' key),
    // resolved in initialize() unless set with setLegacyAlgorithms().
    private List<AlgorithmProfile.LegacyAlgorithm> legacyAlgorithms = null;
    private boolean legacyAlgorithmsSet = false;

    // One (lazily initialized) encryptor per legacy algorithm, created in
    // initialize(). Null if the legacy list is empty.
    private StandardPBEByteEncryptor[] legacyEncryptors = null;

    // Config object set (optionally).
    private PBEConfig config = null;

    /*
     * Set of booleans which indicate whether the config or default values
     * have to be overriden because of the setX methods having been
     * called.
     */
    private boolean algorithmSet = false;
    private boolean passwordSet = false;
    private boolean iterationsSet = false;
    private boolean saltGeneratorSet = false;
    private boolean ivGeneratorSet = false;
    private boolean providerNameSet = false;
    private boolean providerSet = false;
    private boolean cryptoProviderSet = false;
    
    
    /*
     * Flag which indicates whether the encryptor has been initialized or not.
     * 
     * Once initialized, no further modifications to its configuration will
     * be allowed.
     */
    private boolean initialized = false;

    
    // Encryption key generated.
    private SecretKey key = null;
    
    // Ciphers to be used for encryption and decryption.
    private Cipher encryptCipher = null;
    private Cipher decryptCipher = null;
    

    // Flag which indicates whether the salt generator being used is a
    // FixedSaltGenerator implementation (in which case some optimizations can
    // be applied).
    private boolean optimizingDueFixedSalt = false;
    private byte[] fixedSaltInUse = null;
    // Parameter spec the ciphers were initialized with (fixed salt only),
    // used to reset the decryption cipher after a failed decryption.
    private AlgorithmParameterSpec fixedSaltParameterSpec = null;

    
    
    
    /**
     * Creates a new instance of <tt>StandardPBEByteEncryptor</tt>.
     */
    public StandardPBEByteEncryptor() {
        super();
    }

    
    /**
     * <p>
     * Sets a <tt>{@link org.jasypt.encryption.pbe.config.PBEConfig}</tt> object 
     * for the encryptor. If this config
     * object is set, it will be asked values for:
     * </p>
     * 
     * <ul>
     *   <li>Algorithm</li>
     *   <li>Security Provider (or provider name)</li>
     *   <li>Password</li>
     *   <li>Hashing iterations for obtaining the encryption key</li>
     *   <li>Salt generator</li>
     *   <li>IV generator</li>
     * </ul>
     * 
     * <p>
     * The non-null values it returns will override the default ones, 
     * <i>and will be overriden by any values specified with a <tt>setX</tt>
     * method</i>.
     * </p>
     * 
     * @param config the <tt>PBEConfig</tt> object to be used as the 
     *               source for configuration parameters.
     */
    public synchronized void setConfig(PBEConfig config) {
        CommonUtils.validateNotNull(config, "Config cannot be set null");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.config = config;
    }

    
    /**
     * <p>
     * Sets the algorithm to be used for encryption, like 
     * <tt>PBEWithMD5AndDES</tt>.
     * </p>
     * <p>
     * This algorithm has to be supported by your JCE provider (if you specify
     * one, or the default JVM provider if you don't) and, if it is supported,
     * you can also specify <i>mode</i> and <i>padding</i> for 
     * it, like <tt>ALGORITHM/MODE/PADDING</tt>.
     * </p>
     * 
     * @param algorithm the name of the algorithm to be used.
     */
    public synchronized void setAlgorithm(String algorithm) {
        CommonUtils.validateNotEmpty(algorithm, "Algorithm cannot be set empty");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.algorithm = algorithm;
        this.algorithmSet = true;
    }
    
    
    /**
     * <p>
     * Sets the password to be used.
     * </p>
     * <p>
     * <b>There is no default value for password</b>, so not setting
     * this parameter either from a 
     * {@link org.jasypt.encryption.pbe.config.PBEConfig} object or from
     * a call to <tt>setPassword</tt> will result in an
     * EncryptionInitializationException being thrown during initialization.
     * </p>
     * 
     * @param password the password to be used.
     */
    public synchronized void setPassword(String password) {
        CommonUtils.validateNotEmpty(password, "Password cannot be set empty");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        if (this.password != null) {
            // We clean the old password, if there is one.
            cleanPassword(this.password);
        }
        this.password = password.toCharArray();
        this.passwordSet = true;
    }
    
    
    /**
     * <p>
     * Sets the password to be used, as a char[].
     * </p>
     * <p>
     * This allows the password to be specified as a <i>cleanable</i>
     * char[] instead of a String, in extreme security conscious environments
     * in which no copy of the password as an immutable String should
     * be kept in memory.
     * </p>
     * <p>
     * <b>Important</b>: the array specified as a parameter WILL BE COPIED
     * in order to be stored as encryptor configuration. The caller of
     * this method will therefore be responsible for its cleaning (jasypt
     * will only clean the internally stored copy).
     * </p>
     * <p>
     * <b>There is no default value for password</b>, so not setting
     * this parameter either from a 
     * {@link org.jasypt.encryption.pbe.config.PBEConfig} object or from
     * a call to <tt>setPassword</tt> will result in an
     * EncryptionInitializationException being thrown during initialization.
     * </p>
     * 
     * @since 1.8
     * 
     * @param password the password to be used.
     */
    public synchronized void setPasswordCharArray(char[] password) {
        CommonUtils.validateNotNull(password, "Password cannot be set null");
        CommonUtils.validateIsTrue(password.length > 0, "Password cannot be set empty");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        if (this.password != null) {
            // We clean the old password, if there is one.
            cleanPassword(this.password);
        }
        this.password = new char[password.length];
        System.arraycopy(password, 0, this.password, 0, password.length);
        this.passwordSet = true;
    }
    
    
    /**
     * <p>
     * Set the number of hashing iterations applied to obtain the
     * encryption key.
     * </p>
     * <p>
     * This mechanism is explained in 
     * <a href="http://www.rsasecurity.com/rsalabs/node.asp?id=2127" 
     * target="_blank">PKCS &#035;5: Password-Based Cryptography Standard</a>.
     * </p>
     * 
     * @param keyObtentionIterations the number of iterations
     */
    public synchronized void setKeyObtentionIterations(
            int keyObtentionIterations) {
        CommonUtils.validateIsTrue(keyObtentionIterations > 0, 
                "Number of iterations for key obtention must be " +
                "greater than zero");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.keyObtentionIterations = keyObtentionIterations;
        this.iterationsSet = true;
    }

    
    /**
     * <p>
     * Sets the salt generator to be used. If no salt generator is specified,
     * an instance of {@link org.jasypt.salt.RandomSaltGenerator} will be used. 
     * </p>
     * 
     * @param saltGenerator the salt generator to be used.
     */
    public synchronized void setSaltGenerator(SaltGenerator saltGenerator) {
        CommonUtils.validateNotNull(saltGenerator, "Salt generator cannot be set null");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.saltGenerator = saltGenerator;
        this.saltGeneratorSet = true;
    }

    /**
     * <p>
     * Sets the IV generator to be used. If no IV generator is specified,
     * an instance of {@link org.jasypt.iv.NoIvGenerator} will be used.
     * </p>
     *
     * @param ivGenerator the IV generator to be used.
     */
    public synchronized void setIvGenerator(IvGenerator ivGenerator) { ;
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.ivGenerator = ivGenerator;
        this.ivGeneratorSet = true;
    }
    
    
    /**
     * <p>
     * Sets the name of the security provider to be asked for the
     * encryption algorithm. This security provider has to be registered 
     * beforehand at the JVM security framework. 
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
     *                     for the encryption algorithm.
     */
    public synchronized void setProviderName(String providerName) {
        CommonUtils.validateNotNull(providerName, "Provider name cannot be set null");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.providerName = providerName;
        this.providerNameSet = true;
    }
    
    
    /**
     * <p>
     * Sets the security provider to be asked for the encryption algorithm.
     * The provider does not have to be registered at the security 
     * infrastructure beforehand, and its being used here will not result in
     * its being registered.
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
     */
    public synchronized void setProvider(Provider provider) {
        CommonUtils.validateNotNull(provider, "Provider cannot be set null");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.provider = provider;
        this.providerSet = true;
    }


    /**
     * <p>
     * Sets the {@link CryptoProvider} to be used for obtaining the
     * <tt>SecretKeyFactory</tt>, the <tt>Cipher</tt> objects and the PBE
     * parameter specs. The security provider / provider name set on this
     * encryptor (if any) are passed to it as a {@link ProviderRef}.
     * </p>
     * <p>
     * A crypto provider set with this method overrides the one returned by
     * a {@link CryptoProviderAwarePBEConfig} config object, which in turn
     * overrides the default one ({@link CryptoProviders#getDefault()}).
     * Setting <tt>null</tt> removes the explicit setting, so that the
     * config's crypto provider (if any) or else the default one is used.
     * </p>
     * <p>
     * If an explicit (or config) crypto provider is in effect, the default
     * {@link RandomSaltGenerator} / {@link RandomIvGenerator} created by this
     * encryptor (when no salt / IV generator is configured) also obtain their
     * <tt>SecureRandom</tt> from it. Salt and IV generators supplied by the
     * user are never modified.
     * </p>
     *
     * @since 1.9.4
     *
     * @param cryptoProvider the crypto provider to be used, or <tt>null</tt>
     *        to remove the explicit setting.
     * @throws AlreadyInitializedException if the encryptor has already been
     *         initialized.
     */
    public synchronized void setCryptoProvider(final CryptoProvider cryptoProvider) {
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.cryptoProvider = cryptoProvider;
        this.cryptoProviderSet = (cryptoProvider != null);
    }


    /**
     * <p>
     * Sets the name of the {@link CryptoPolicy} profile providing the default
     * values (algorithm, key-obtention iterations, salt and IV sizes, IV
     * generator and legacy algorithms) for this encryptor. It must be the
     * name of an existing profile starting with <tt>pbe.</tt> (for example
     * {@link CryptoPolicy#PROFILE_PBE_STRONG}).
     * </p>
     * <p>
     * The profile is the lowest-precedence layer only: values specified
     * with a <tt>setX</tt> method or by a
     * {@link org.jasypt.encryption.pbe.config.PBEConfig} object still win.
     * The profile values are resolved when the encryptor is initialized.
     * </p>
     * <p>
     * Default: {@link CryptoPolicy#PROFILE_PBE_DEFAULT}.
     * </p>
     *
     * @since 1.9.4
     *
     * @param profileName the name of the <tt>pbe.*</tt> profile.
     * @throws IllegalArgumentException if the name is empty, does not
     *         correspond to an existing profile, or does not start with
     *         <tt>pbe.</tt>.
     * @throws AlreadyInitializedException if the encryptor has already been
     *         initialized.
     */
    public synchronized void setProfile(final String profileName) {
        CommonUtils.validateNotEmpty(profileName, "Profile name cannot be set empty");
        CommonUtils.validateIsTrue(
                CryptoPolicy.getProfileNames().contains(profileName),
                "Unknown crypto policy profile: " + profileName);
        CommonUtils.validateIsTrue(
                profileName.startsWith("pbe."),
                "Profile is not a PBE profile: " + profileName);
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.profileName = profileName;
    }


    /*
     * Sets the legacy algorithms explicitly instead of resolving them from
     * the profile. Used for clones (which get the list resolved by the
     * original encryptor) and for the internal legacy encryptors themselves
     * (which get an empty list, so that there is no recursion).
     */
    synchronized void setLegacyAlgorithms(
            final List<AlgorithmProfile.LegacyAlgorithm> legacyAlgorithms) {
        CommonUtils.validateNotNull(legacyAlgorithms, "Legacy algorithms cannot be set null");
        if (isInitialized()) {
            throw new AlreadyInitializedException();
        }
        this.legacyAlgorithms = 
            Collections.unmodifiableList(
                    new ArrayList<AlgorithmProfile.LegacyAlgorithm>(legacyAlgorithms));
        this.legacyAlgorithmsSet = true;
    }


    
    


    
    
    
    
    /*
     * Clone this encryptor 'size' times and initialize it.
     * This encryptor will be at position 0 itself.
     * Clones will NOT be initialized.
     */
    synchronized StandardPBEByteEncryptor[] cloneAndInitializeEncryptor(final int size) {

        if (isInitialized()) {
            throw new EncryptionInitializationException(
                    "Cannot clone encryptor if it has been already initialized");
        }

        // If there is a config object, this forces the password configured value 
        // (if any) into the this.password property.
        resolveConfigurationPassword();
        
        final char[] copiedPassword = new char[this.password.length];
        System.arraycopy(this.password, 0, copiedPassword, 0, this.password.length);

        // Initialize the encryptor - note that this will clean the 
        // password (that's why copied it before)
        initialize();

        final StandardPBEByteEncryptor[] clones = new StandardPBEByteEncryptor[size];

        clones[0] = this;
        
        for (int i = 1; i < size; i++) {
            
            final StandardPBEByteEncryptor clone = new StandardPBEByteEncryptor();
            copyConfigurationTo(clone, copiedPassword);
            
            clones[i] = clone;
            
        }
        
        cleanPassword(copiedPassword);
        
        return clones;
        
    }
    
    
    
    
    /**
     * <p>
     *   Returns true if the encryptor has already been initialized, false if
     *   not.<br/> 
     *   Initialization happens:
     * </p>
     * <ul>
     *   <li>When <tt>initialize</tt> is called.</li>
     *   <li>When <tt>encrypt</tt> or <tt>decrypt</tt> are called for the
     *       first time, if <tt>initialize</tt> has not been called before.</li>
     * </ul>
     * <p>
     *   Once an encryptor has been initialized, trying to
     *   change its configuration will
     *   result in an <tt>AlreadyInitializedException</tt> being thrown.
     * </p>
     * 
     * @return true if the encryptor has already been initialized, false if
     *         not.
     */
    public boolean isInitialized() {
        return this.initialized;
    }

    
    /**
     * <p>
     * Initialize the encryptor.
     * </p>
     * <p>
     * This operation will consist in determining the actual configuration 
     * values to be used, and then initializing the encryptor with them.
     * <br/>
     * These values are decided by applying the following priorities:
     * </p>
     * <ol>
     *   <li>First, the default values are considered (except for password).
     *       Since 1.9.4, the defaults for algorithm, key-obtention
     *       iterations, salt and IV sizes and IV generator are those of the
     *       {@link CryptoPolicy} profile (<tt>pbe.default</tt> unless changed
     *       with {@link #setProfile(String)}), resolved at this point, so
     *       that policy configuration (system properties, environment
     *       variables, <tt>jasypt-crypto.properties</tt>) set before
     *       initialization applies. The default crypto provider is
     *       {@link CryptoProviders#getDefault()}.
     *   </li>
     *   <li>Then, if a 
     *       <tt>{@link org.jasypt.encryption.pbe.config.PBEConfig}</tt> 
     *       object has been set with
     *       <tt>setConfig</tt>, the non-null values returned by its
     *       <tt>getX</tt> methods override the default values (the crypto
     *       provider is taken from configs implementing
     *       {@link CryptoProviderAwarePBEConfig}, if non-null).</li>
     *   <li>Finally, if the corresponding <tt>setX</tt> method has been called
     *       on the encryptor itself for any of the configuration parameters, 
     *       the values set by these calls override all of the above.</li>
     * </ol>
     * <p>
     *   Once an encryptor has been initialized, trying to
     *   change its configuration will
     *   result in an <tt>AlreadyInitializedException</tt> being thrown.
     * </p>
     * 
     * @throws EncryptionInitializationException if initialization could not
     *         be correctly done (for example, no password has been set).
     */
    public synchronized void initialize() {
        
        // Double-check to avoid synchronization issues
        if (!this.initialized) {
            
            /*
             * Default values (lowest precedence) come from the crypto policy
             * profile, resolved now. They replace the DEFAULT_* constants only
             * where no setX method has been called.
             */
            final AlgorithmProfile profile = CryptoPolicy.get(this.profileName);
            if (!this.algorithmSet) {
                this.algorithm = profile.getAlgorithm();
            }
            if (!this.iterationsSet) {
                this.keyObtentionIterations = profile.getIterations();
            }
            this.saltSizeBytes = profile.getSaltSizeBytes();
            this.ivSizeBytes = profile.getIvSizeBytes();
            if (!this.legacyAlgorithmsSet) {
                this.legacyAlgorithms = profile.getLegacyAlgorithms();
            }
            
            /*
             * If a PBEConfig object has been set, we need to 
             * consider the values it returns (if, for each value, the
             * corresponding "setX" method has not been called).
             */
            if (this.config != null) {

                resolveConfigurationPassword();
                
                final String configAlgorithm = this.config.getAlgorithm();
                if (configAlgorithm != null) {
                    CommonUtils.validateNotEmpty(configAlgorithm, 
                            "Algorithm cannot be set empty");
                }
                
                final Integer configKeyObtentionIterations = 
                    this.config.getKeyObtentionIterations();
                if (configKeyObtentionIterations != null) {
                    CommonUtils.validateIsTrue(configKeyObtentionIterations.intValue() > 0, 
                            "Number of iterations for key obtention must be " +
                            "greater than zero");
                }
                
                final SaltGenerator configSaltGenerator = this.config.getSaltGenerator();

                final IvGenerator configIvGenerator = this.config.getIvGenerator();
                
                final String configProviderName = this.config.getProviderName();
                if (configProviderName != null) {
                    CommonUtils.validateNotEmpty(configProviderName,
                            "Provider name cannot be empty");
                }
                
                final Provider configProvider = this.config.getProvider();
                
                this.algorithm = 
                    ((this.algorithmSet) || (configAlgorithm == null))?
                            this.algorithm : configAlgorithm;
                this.keyObtentionIterations = 
                    ((this.iterationsSet) || 
                     (configKeyObtentionIterations == null))?
                            this.keyObtentionIterations : 
                            configKeyObtentionIterations.intValue();
                this.saltGenerator = 
                    ((this.saltGeneratorSet) || (configSaltGenerator == null))?
                            this.saltGenerator : configSaltGenerator;
                this.ivGenerator =
                        ((this.ivGeneratorSet) || (configIvGenerator == null))?
                                this.ivGenerator : configIvGenerator;
                this.providerName = 
                    ((this.providerNameSet) || (configProviderName == null))?
                            this.providerName : configProviderName;
                this.provider = 
                    ((this.providerSet) || (configProvider == null))?
                            this.provider : configProvider;
                
            }
            
            /*
             * Crypto provider: setCryptoProvider() > CryptoProviderAwarePBEConfig
             * > CryptoProviders.getDefault().
             */
            boolean customCryptoProvider = this.cryptoProviderSet;
            if (!this.cryptoProviderSet) {
                CryptoProvider configCryptoProvider = null;
                if (this.config instanceof CryptoProviderAwarePBEConfig) {
                    configCryptoProvider = 
                        ((CryptoProviderAwarePBEConfig)this.config).getCryptoProvider();
                }
                if (configCryptoProvider != null) {
                    this.cryptoProvider = configCryptoProvider;
                    customCryptoProvider = true;
                } else {
                    this.cryptoProvider = CryptoProviders.getDefault();
                }
            }
            
            // Crypto provider of the default generators (salt, IV, and the IV
            // generators of legacy entries): a custom crypto provider is the
            // only one consulted (null: the default provider, exactly as the
            // no-arg constructors)
            final CryptoProvider defaultGeneratorCryptoProvider =
                (customCryptoProvider ? this.cryptoProvider : null);
            
            /*
             * If the encryptor was not set a salt generator in any way,
             * it is time to apply its default value.
             */
            if (this.saltGenerator == null) {
                this.saltGenerator = new RandomSaltGenerator(
                        CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_SALT).getSecureRandomAlgorithm(),
                        defaultGeneratorCryptoProvider);
            }

            /*
             * Default value comes from the profile: a no-op IV generator
             * (ivGenerator=none, the built-in value for pbe.default, to maintain
             * backwards compatibility) or a random IV generator (ivGenerator=random).
             */
            if (this.ivGenerator == null) {
                this.ivGenerator = createDefaultIvGenerator(
                        profile.getIvGenerator(), defaultGeneratorCryptoProvider);
            }
            
            StandardPBEByteEncryptor[] legacyEncryptorsToBeSet = null;
            
            try {
            
                // Password cannot be null.
                if (this.password == null) {
                    throw new EncryptionInitializationException(
                            "Password not set for Password Based Encryptor");
                }
                
                // Legacy encryptors (if any) need the password, so they are
                // created before it is cleaned. They are initialized lazily,
                // so each keeps its own password copy until it is first used
                // (see the class Javadoc).
                legacyEncryptorsToBeSet = 
                    createLegacyEncryptors(defaultGeneratorCryptoProvider);
                
                // Normalize password to NFC form
                final char[] normalizedPassword = Normalizer.normalizeToNfc(this.password);
                
                /*
                 * Encryption and decryption Ciphers are created the usual way.
                 */
                final PBEKeySpec pbeKeySpec = new PBEKeySpec(normalizedPassword);
                
                // We don't need the char[] passwords anymore -> clean!
                cleanPassword(this.password);
                cleanPassword(normalizedPassword);
                
                
                // Provider object > provider name > default, as before.
                final ProviderRef providerRef = 
                    ProviderRef.from(this.provider, this.providerName);
                
                final SecretKeyFactory factory =
                    this.cryptoProvider.getSecretKeyFactory(this.algorithm, providerRef);
                
                this.key = factory.generateSecret(pbeKeySpec);
                
                this.encryptCipher = 
                    this.cryptoProvider.getCipher(this.algorithm, providerRef);
                this.decryptCipher = 
                    this.cryptoProvider.getCipher(this.algorithm, providerRef);

            } catch (EncryptionInitializationException e) {
                throw e;
            } catch (Throwable t) {
                throw new EncryptionInitializationException(t);
            }
            

            // The salt size and the IV size for the chosen algorithm are set to be equal
            // to the algorithm's block size (if it is a block algorithm).
            final int algorithmBlockSize = this.encryptCipher.getBlockSize();
            if (algorithmBlockSize > 0) {
                this.saltSizeBytes = algorithmBlockSize;
                this.ivSizeBytes = algorithmBlockSize;
            }
            
            
            this.optimizingDueFixedSalt = (this.saltGenerator instanceof FixedSaltGenerator)
                                            && (this.ivGenerator instanceof NoIvGenerator);
            
            if (this.optimizingDueFixedSalt) {
                
                // Create salt
                this.fixedSaltInUse = 
                    this.saltGenerator.generateSalt(this.saltSizeBytes);

                /*
                 * Initialize the Cipher objects themselves. Due to the fact that
                 * we will be using a fixed salt, this can be done just once, which
                 * means a better performance at the encrypt/decrypt methods. 
                 */
                
                final AlgorithmParameterSpec parameterSpec = 
                    this.cryptoProvider.createPBEParameterSpec(
                            this.fixedSaltInUse, this.keyObtentionIterations, null);
                this.fixedSaltParameterSpec = parameterSpec;

                try {
                    
                    this.encryptCipher.init(
                            Cipher.ENCRYPT_MODE, this.key, parameterSpec);
                    this.decryptCipher.init(
                            Cipher.DECRYPT_MODE, this.key, parameterSpec);
                    
                } catch (final Exception e) {
                    // If encryption fails, it is more secure not to return any 
                    // information about the cause in nested exceptions. Simply fail.
                    throw new EncryptionOperationNotPossibleException();
                }
                
                
            }
            
            
            this.legacyEncryptors = legacyEncryptorsToBeSet;
            
            this.initialized = true;
            
        }
        
    }


    /*
     * Creates the IV generator used when none was set explicitly or by the
     * config, for an IV generator type (profile key "ivGenerator", or the
     * IV generator component of a legacy entry): a RandomIvGenerator driven
     * by the random.iv profile for "random", a NoIvGenerator otherwise (the
     * built-in value of pbe.default, which maintains backwards compatibility).
     * The crypto provider is the custom one of this encryptor, or null for
     * the default provider.
     */
    private static IvGenerator createDefaultIvGenerator(final String ivGeneratorType,
            final CryptoProvider cryptoProviderOrNull) {
        if (AlgorithmProfile.IV_GENERATOR_RANDOM.equals(ivGeneratorType)) {
            return new RandomIvGenerator(
                    CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_IV).getSecureRandomAlgorithm(),
                    cryptoProviderOrNull);
        }
        return new NoIvGenerator();
    }


    /*
     * Creates one uninitialized encryptor per legacy algorithm, sharing the
     * password, salt generator, IV generator, security provider and crypto
     * provider of this one. An entry with an IV generator component
     * (algorithm:iterations:ivGenerator) gets its own IV generator of that
     * type instead of this one's, created like this encryptor's default one
     * (with the same crypto provider), so that data with a different IV
     * layout (for example no IV, after rotating to a random-IV algorithm)
     * can still be decrypted. Returns null if there are no legacy
     * algorithms. Must be called from initialize(), once the configuration
     * has been resolved and before the password is cleaned. Each legacy
     * encryptor keeps its own password copy until its lazy initialization
     * (first decryption fallback), which cleans it.
     */
    private StandardPBEByteEncryptor[] createLegacyEncryptors(
            final CryptoProvider defaultGeneratorCryptoProvider) {
        
        if (this.legacyAlgorithms == null || this.legacyAlgorithms.isEmpty()) {
            return null;
        }
        
        final List<AlgorithmProfile.LegacyAlgorithm> noLegacyAlgorithms = 
            Collections.emptyList();
        
        final StandardPBEByteEncryptor[] encryptors = 
            new StandardPBEByteEncryptor[this.legacyAlgorithms.size()];
        
        for (int i = 0; i < encryptors.length; i++) {
            
            final AlgorithmProfile.LegacyAlgorithm legacyAlgorithm = 
                this.legacyAlgorithms.get(i);
            
            final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
            copyConfigurationTo(encryptor, this.password);
            encryptor.setAlgorithm(legacyAlgorithm.getAlgorithm());
            encryptor.setKeyObtentionIterations(
                    legacyAlgorithm.hasIterations()? 
                            legacyAlgorithm.getIterations().intValue() : 
                            this.keyObtentionIterations);
            if (legacyAlgorithm.hasIvGenerator()) {
                encryptor.setIvGenerator(createDefaultIvGenerator(
                        legacyAlgorithm.getIvGenerator(), defaultGeneratorCryptoProvider));
            }
            encryptor.setLegacyAlgorithms(noLegacyAlgorithms);
            
            encryptors[i] = encryptor;
            
        }
        
        return encryptors;
        
    }


    /*
     * Copies onto 'target' every configuration property that must match this
     * encryptor (password, algorithm, iterations, security provider, salt and
     * IV generators, profile, crypto provider and legacy algorithms). Used for
     * pool clones and legacy encryptors; callers override what differs.
     */
    private void copyConfigurationTo(final StandardPBEByteEncryptor target, 
            final char[] passwordToUse) {
        target.setPasswordCharArray(passwordToUse);
        if (CommonUtils.isNotEmpty(this.algorithm)) {
            target.setAlgorithm(this.algorithm);
        }
        target.setKeyObtentionIterations(this.keyObtentionIterations);
        if (this.provider != null) {
            target.setProvider(this.provider);
        }
        if (this.providerName != null) {
            target.setProviderName(this.providerName);
        }
        if (this.saltGenerator != null) {
            target.setSaltGenerator(this.saltGenerator);
        }
        if (this.ivGenerator != null) {
            target.setIvGenerator(this.ivGenerator);
        }
        target.setProfile(this.profileName);
        target.setCryptoProvider(this.cryptoProvider);
        target.setLegacyAlgorithms(this.legacyAlgorithms);
    }


    
    private synchronized void resolveConfigurationPassword() {
        
        // Double-check to avoid synchronization issues
        if (!this.initialized) {
            
            if (this.config != null && !this.passwordSet) {
                
                // Get the configured password. If the config object implements
                // CleanablePassword, we get password directly as a char array
                // in order to avoid unnecessary creation of immutable Strings
                // containing such password.
                char[] configPassword = null;
                if (this.config instanceof PBECleanablePasswordConfig) {
                    configPassword = ((PBECleanablePasswordConfig)this.config).getPasswordCharArray();
                } else {
                    final String configPwd = this.config.getPassword();
                    if (configPwd != null) {
                        configPassword = configPwd.toCharArray();
                    }
                }

                if (configPassword != null) {
                    CommonUtils.validateIsTrue(configPassword.length > 0, 
                            "Password cannot be set empty");
                }

                if (configPassword != null) {
                    this.password = new char[configPassword.length];
                    System.arraycopy(configPassword, 0, this.password, 0, configPassword.length);
                    this.passwordSet = true;
                    cleanPassword(configPassword);
                }
                
                // Finally, clean the password at the configuration object
                if (this.config instanceof PBECleanablePasswordConfig) {
                    ((PBECleanablePasswordConfig)this.config).cleanPassword();
                }
                
                
            }
            
        }
        
    }

        
    
    private static void cleanPassword(final char[] password) {
        if (password != null) {
            synchronized (password) {
                final int pwdLength = password.length;
                for (int i = 0; i < pwdLength; i++) {
                    password[i] = (char)0;
                }
            }
        }
    }
    
    

    /**
     * <p>
     * Encrypts a message using the specified configuration.
     * </p>
     * <p>
     * The mechanisms applied to perform the encryption operation are described
     * in <a href="http://www.rsasecurity.com/rsalabs/node.asp?id=2127" 
     * target="_blank">PKCS &#035;5: Password-Based Cryptography Standard</a>.
     * </p>
     * <p>
     * This encryptor uses a salt and IV for each encryption
     * operation. Sizes of the salt and IV depends on the algorithm
     * being used. The salt and the IV, if generated by a random generator,
     * they are also appended unencrypted at the beginning
     * of the results so that a decryption operation can be performed.
     * </p>
     * <p>
     * <b>If a random salt generator is used, two encryption results for 
     * the same message will always be different
     * (except in the case of random salt coincidence)</b>. This may enforce
     * security by difficulting brute force attacks on sets of data at a time
     * and forcing attackers to perform a brute force attack on each separate
     * piece of encrypted data.
     * The same is applied if a random IV generator is used.
     * </p>
     * 
     * @param message the byte array message to be encrypted
     * @return the result of encryption 
     * @throws EncryptionOperationNotPossibleException if the encryption 
     *         operation fails, ommitting any further information about the
     *         cause for security reasons.
     * @throws EncryptionInitializationException if initialization could not
     *         be correctly done (for example, no password has been set).
     */
    public byte[] encrypt(final byte[] message) 
            throws EncryptionOperationNotPossibleException {
        
        if (message == null) {
            return null;
        }
        
        // Check initialization
        if (!isInitialized()) {
            initialize();
        }
        
        try {

            final byte[] salt;
            byte[] iv = null;
            byte[] encryptedMessage;
            if (this.optimizingDueFixedSalt) {

                salt = this.fixedSaltInUse;
                
                synchronized (this.encryptCipher) {
                    encryptedMessage = this.encryptCipher.doFinal(message);
                }
                
            } else {
            
                // Create salt
                salt = this.saltGenerator.generateSalt(this.saltSizeBytes);

                // Create IV
                iv = this.ivGenerator.generateIv(this.ivSizeBytes);


                /*
                 * Perform encryption using the Cipher
                 */
                final AlgorithmParameterSpec parameterSpec = 
                    this.cryptoProvider.createPBEParameterSpec(
                            salt, this.keyObtentionIterations, iv);
    
                synchronized (this.encryptCipher) {
                    this.encryptCipher.init(
                            Cipher.ENCRYPT_MODE, this.key, parameterSpec);
                    encryptedMessage = this.encryptCipher.doFinal(message);
                }
                
            }

            // We build an array containing both the unencrypted IV
            // and the result of the encryption. This is done only
            // if the IV generator we are using specifies to do so.
            if (this.ivGenerator.includePlainIvInEncryptionResults()) {

                // Insert plain IV before the encryption result
                encryptedMessage = CommonUtils.appendArrays(iv, encryptedMessage);

            }
            
            // Finally we build an array containing both the unencrypted salt
            // and the result of the encryption. This is done only
            // if the salt generator we are using specifies to do so.
            if (this.saltGenerator.includePlainSaltInEncryptionResults()) {
                
                // Insert unhashed salt before the encryption result
                encryptedMessage = CommonUtils.appendArrays(salt, encryptedMessage);
                
            }

            
            return encryptedMessage;
            
        } catch (final InvalidKeyException e) {
            // The problem could be not having the unlimited strength policies
            // installed, so better give a usefull error message.
            handleInvalidKeyException(e);
            throw new EncryptionOperationNotPossibleException();
        } catch (final Exception e) {
            // If encryption fails, it is more secure not to return any 
            // information about the cause in nested exceptions. Simply fail.
            throw new EncryptionOperationNotPossibleException();
        }
        
    }


    /**
     * <p>
     * Decrypts a message using the specified configuration.
     * </p>
     * <p>
     * The mechanisms applied to perform the decryption operation are described
     * in <a href="http://www.rsasecurity.com/rsalabs/node.asp?id=2127" 
     * target="_blank">PKCS &#035;5: Password-Based Cryptography Standard</a>.
     * </p>
     * <p>
     * If a random salt generator is used, this decryption operation will
     * expect to find an unencrypted salt at the 
     * beginning of the encrypted input, so that the decryption operation can be
     * correctly performed (there is no other way of knowing it).
     * </p>
     * <p>
     * If a random IV generator is used, this decryption operation will
     * expect to find an unencrypted IV at the
     * beginning of the encrypted input, so that the decryption operation can be
     * correctly performed (there is no other way of knowing it).
     * </p>
     *
     * <p>
     * Since 1.9.4, if the profile defines <tt>legacy</tt> algorithms and
     * decryption with the primary configuration fails, each legacy
     * algorithm is tried in order (see the class documentation). If all of
     * them fail, the exception raised by the primary configuration is
     * thrown.
     * </p>
     *
     * @param encryptedMessage the byte array message to be decrypted
     * @return the result of decryption 
     * @throws EncryptionOperationNotPossibleException if the decryption 
     *         operation fails, ommitting any further information about the
     *         cause for security reasons.
     * @throws EncryptionInitializationException if initialization could not
     *         be correctly done (for example, no password has been set).
     */
    public byte[] decrypt(final byte[] encryptedMessage) 
            throws EncryptionOperationNotPossibleException {
        
        if (encryptedMessage == null) {
            return null;
        }
        
        // Check initialization
        if (!isInitialized()) {
            initialize();
        }

        try {
            
            return decryptPrimary(encryptedMessage);
            
        } catch (final EncryptionOperationNotPossibleException e) {
            
            final StandardPBEByteEncryptor[] legacy = this.legacyEncryptors;
            if (legacy == null) {
                throw e;
            }
            
            for (int i = 0; i < legacy.length; i++) {
                try {
                    return legacy[i].decrypt(encryptedMessage);
                } catch (final EncryptionOperationNotPossibleException ignored) {
                    // Try the next legacy algorithm
                } catch (final EncryptionInitializationException ignored) {
                    // Try the next legacy algorithm
                }
            }
            
            // No legacy algorithm worked: fail exactly as the primary did.
            throw e;
            
        }
        
    }

    
    /*
     * Decrypts a message using the primary configuration (the encryptor
     * must already be initialized).
     */
    private byte[] decryptPrimary(final byte[] encryptedMessage) 
            throws EncryptionOperationNotPossibleException {


        if (this.saltGenerator.includePlainSaltInEncryptionResults()
                && this.ivGenerator.includePlainIvInEncryptionResults()) {
            // Check that the received message is bigger than the salt + IV
            if (encryptedMessage.length <= this.saltSizeBytes + this.ivSizeBytes) {
                throw new EncryptionOperationNotPossibleException();
            }
        } else if (this.saltGenerator.includePlainSaltInEncryptionResults()) {
            // Check that the received message is bigger than the salt
            if (encryptedMessage.length <= this.saltSizeBytes) {
                throw new EncryptionOperationNotPossibleException();
            }
        } else if (this.ivGenerator.includePlainIvInEncryptionResults()) {
            // Check that the received message is bigger than the IV
            if (encryptedMessage.length <= this.ivSizeBytes) {
                throw new EncryptionOperationNotPossibleException();
            }
        }


        try {

            // If we are using a salt generator which specifies the salt
            // to be included into the encrypted message itself, get it from 
            // there. If not, the salt is supposed to be fixed and thus the
            // salt generator can be safely asked for it again.
            byte[] salt = null; 
            byte[] encryptedMessageKernel = null; 
            if (this.saltGenerator.includePlainSaltInEncryptionResults()) {
                
                final int saltStart = 0;
                final int saltSize = 
                    (this.saltSizeBytes < encryptedMessage.length? this.saltSizeBytes : encryptedMessage.length);
                final int encMesKernelStart =
                    (this.saltSizeBytes < encryptedMessage.length? this.saltSizeBytes : encryptedMessage.length);
                final int encMesKernelSize = 
                    (this.saltSizeBytes < encryptedMessage.length? (encryptedMessage.length - this.saltSizeBytes) : 0);
                
                salt = new byte[saltSize];
                encryptedMessageKernel = new byte[encMesKernelSize];
                
                System.arraycopy(encryptedMessage, saltStart, salt, 0, saltSize);
                System.arraycopy(encryptedMessage, encMesKernelStart, encryptedMessageKernel, 0, encMesKernelSize);
                
            } else if (!this.optimizingDueFixedSalt){
                
                salt = this.saltGenerator.generateSalt(this.saltSizeBytes);
                encryptedMessageKernel = encryptedMessage;
                
            } else {
                // this.optimizingDueFixedSalt == true
                
                salt = this.fixedSaltInUse;
                encryptedMessageKernel = encryptedMessage;
                
            }

            byte[] iv = null;
            byte[] finalEncryptedMessageKernel = null;
            if (this.ivGenerator.includePlainIvInEncryptionResults()) {

                final int ivStart = 0;
                final int ivSize =
                        (this.ivSizeBytes < encryptedMessageKernel.length? this.ivSizeBytes : encryptedMessageKernel.length);
                final int encMesKernelStart =
                        (this.ivSizeBytes < encryptedMessageKernel.length? this.ivSizeBytes : encryptedMessageKernel.length);
                final int encMesKernelSize =
                        (this.ivSizeBytes < encryptedMessageKernel.length? (encryptedMessageKernel.length - this.ivSizeBytes) : 0);

                iv = new byte[ivSize];
                finalEncryptedMessageKernel = new byte[encMesKernelSize];

                System.arraycopy(encryptedMessageKernel, ivStart, iv, 0, ivSize);
                System.arraycopy(encryptedMessageKernel, encMesKernelStart, finalEncryptedMessageKernel, 0, encMesKernelSize);

            } else {
                iv = ivGenerator.generateIv(ivSizeBytes);
                finalEncryptedMessageKernel = encryptedMessageKernel;

            }
            

            final byte[] decryptedMessage;
            if (this.optimizingDueFixedSalt) {
                
                /*
                 * Fixed salt is being used, therefore no initialization supposedly needed
                 */
                synchronized (this.decryptCipher) {
                    try {
                        decryptedMessage = 
                            this.decryptCipher.doFinal(finalEncryptedMessageKernel);
                    } catch (final GeneralSecurityException e) {
                        // A failed doFinal() can leave the cipher with the
                        // chaining state of the failed operation (JDK bug
                        // 4501868), which would silently corrupt the next
                        // decryption (for example a legacy fallback followed
                        // by a primary decryption): reset it to the state
                        // initialize() left it in, then fail as before.
                        resetFixedSaltDecryptCipher();
                        throw e;
                    }
                }

            } else {
                
                /*
                 * Perform decryption using the Cipher
                 */
                final AlgorithmParameterSpec parameterSpec = 
                    this.cryptoProvider.createPBEParameterSpec(
                            salt, this.keyObtentionIterations, iv);
                     
                synchronized (this.decryptCipher) {
                    this.decryptCipher.init(
                            Cipher.DECRYPT_MODE, this.key, parameterSpec);
                    decryptedMessage = 
                        this.decryptCipher.doFinal(finalEncryptedMessageKernel);
                }

            }
            
            // Return the results
            return decryptedMessage;
            
        } catch (final InvalidKeyException e) {
            // The problem could be not having the unlimited strength policies
            // installed, so better give a usefull error message.
            handleInvalidKeyException(e);
            throw new EncryptionOperationNotPossibleException();
        } catch (final Exception e) {
            // If decryption fails, it is more secure not to return any 
            // information about the cause in nested exceptions. Simply fail.
            throw new EncryptionOperationNotPossibleException();
        }
        
    }    


    /*
     * Re-initializes the fixed-salt decryption cipher (caller holds its lock).
     * If that is not possible, the cipher is left as it is.
     */
    private void resetFixedSaltDecryptCipher() {
        try {
            this.decryptCipher.init(
                    Cipher.DECRYPT_MODE, this.key, this.fixedSaltParameterSpec);
        } catch (final Exception ignored) {
            // Keep the previous behaviour: the original failure is reported
        }
    }


    /*
     * Method used to provide an useful error message in the case that the
     * user tried to use a strong PBE algorithm like TripleDES and he/she
     * has not installed the Unlimited Strength Policy files (the default
     * message for this is simply "invalid key size", which does not provide
     * enough clues for the user to know what is really going on).
     */
    private void handleInvalidKeyException(final InvalidKeyException e) {

        if ((e.getMessage() != null) && 
                ((e.getMessage().toUpperCase().indexOf("KEY SIZE") != -1))) {
            
            throw new EncryptionOperationNotPossibleException(
                    "Encryption raised an exception. A possible cause is " +
                    "you are using strong encryption algorithms and " +
                    "you have not installed the Java Cryptography " + 
                    "Extension (JCE) Unlimited Strength Jurisdiction " +
                    "Policy Files in this Java Virtual Machine");
            
        }
        
    }
    
}

