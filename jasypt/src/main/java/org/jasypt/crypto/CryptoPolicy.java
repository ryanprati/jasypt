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

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.jasypt.exceptions.EncryptionInitializationException;

/**
 * <p>
 * Registry of named {@link AlgorithmProfile}s, whose values can be
 * configured externally.
 * </p>
 * <p>
 * Each jasypt class family uses one profile for its defaults (for example
 * <tt>pbe.default</tt> for <tt>StandardPBEByteEncryptor</tt>,
 * <tt>pbe.basic</tt> for <tt>BasicTextEncryptor</tt>, <tt>random.salt</tt>
 * for <tt>RandomSaltGenerator</tt>). The built-in values of every profile
 * are exactly the values jasypt has always used, so behaviour does not
 * change unless a profile is configured.
 * </p>
 *
 * <h3>Keys</h3>
 * <p>
 * Each profile is described by the keys {@value #KEY_ALGORITHM},
 * {@value #KEY_ITERATIONS}, {@value #KEY_SALT_SIZE_BYTES},
 * {@value #KEY_IV_GENERATOR} (<tt>none</tt> or <tt>random</tt>),
 * {@value #KEY_IV_SIZE_BYTES}, {@value #KEY_SECURE_RANDOM_ALGORITHM},
 * {@value #KEY_LEGACY} (comma-separated
 * <tt>algorithm[:iterations[:ivGenerator]]</tt> entries, see
 * {@link #parseLegacy(String)}; the <tt>ivGenerator</tt> component is only
 * accepted by <tt>pbe.*</tt> profiles) and {@value #KEY_OUTPUT_TYPE} (<tt>base64</tt> or
 * <tt>hexadecimal</tt>). Only the keys that apply to a profile are
 * consulted; for example the IV keys are ignored for digest profiles, and
 * the <tt>random.*</tt> profiles only use
 * {@value #KEY_SECURE_RANDOM_ALGORITHM}. Fields of keys that do not apply
 * keep the neutral values documented in {@link AlgorithmProfile}.
 * </p>
 * <p>
 * <b>Salt generation is governed by the <tt>random.salt</tt> profile.</b>
 * The <tt>random.salt</tt> profile's {@value #KEY_SECURE_RANDOM_ALGORITHM}
 * is the single authoritative source for the <tt>SecureRandom</tt> algorithm
 * of the default salt generators, for digesters and password encryptors as
 * well as for PBE encryptors. The {@value #KEY_SECURE_RANDOM_ALGORITHM} key
 * of the <tt>digest.*</tt> and <tt>password.*</tt> profiles is accepted and
 * validated, but it is not used to generate salts. When it is configured,
 * a warning is logged (<tt>java.util.logging</tt> logger
 * <tt>org.jasypt.crypto.CryptoPolicy</tt>, once per policy instance, profile,
 * source and value) pointing to <tt>random.salt</tt> instead.
 * </p>
 *
 * <h3>Precedence</h3>
 * <p>
 * Each key of a profile is resolved independently, from highest to lowest
 * precedence:
 * </p>
 * <ol>
 *   <li>System property <tt>jasypt.crypto.&lt;profile&gt;.&lt;key&gt;</tt>,
 *       for example <tt>jasypt.crypto.pbe.default.saltSizeBytes</tt>.</li>
 *   <li>Environment variable <tt>JASYPT_CRYPTO_&lt;PROFILE&gt;_&lt;KEY&gt;</tt>:
 *       the profile name is upper-cased with <tt>.</tt> and <tt>-</tt>
 *       replaced by <tt>_</tt>, and the camelCase key is converted to
 *       UPPER_SNAKE case, for example
 *       <tt>JASYPT_CRYPTO_PBE_DEFAULT_SALT_SIZE_BYTES</tt>.</li>
 *   <li>The properties file <tt>jasypt-crypto.properties</tt>, with the same
 *       key names as the system properties. If the system property
 *       <tt>jasypt.crypto.config</tt> is set, the file at that path is used
 *       (and must be readable); otherwise the classpath resource
 *       <tt>jasypt-crypto.properties</tt> is looked up with the thread
 *       context class loader and then with the class loader of this class.
 *       If no file is found, this source is simply skipped.</li>
 *   <li>The built-in default value.</li>
 * </ol>
 * <p>
 * An explicit configuration on an encryptor or digester (setters,
 * <tt>PBEConfig</tt>/<tt>DigesterConfig</tt>) always takes precedence over the
 * policy; that is enforced by the consumer classes.
 * </p>
 *
 * <h3>Lifecycle</h3>
 * <p>
 * System properties and environment variables are consulted on every call
 * to {@link #get(String)} / {@link #getProfile(String)}, so changes made at
 * runtime are seen by objects initialized afterwards. The properties file is
 * loaded lazily, once, and cached; {@link #reset()} discards the cache
 * (meant for tests).
 * </p>
 *
 * <h3>Validation</h3>
 * <p>
 * Configured values are trimmed and validated when the profile is resolved:
 * non-numeric iteration counts or sizes, iteration counts lower than 1,
 * negative sizes, empty algorithm names, unknown IV generator or output
 * types, malformed legacy lists, and legacy entries with an IV generator
 * component in a profile without IV generator cause an
 * {@link EncryptionInitializationException} naming the key and the source
 * of the invalid value. Asking for a profile that does not exist causes an
 * {@link IllegalArgumentException}.
 * </p>
 *
 * <h3>Format-bound profiles</h3>
 * <p>
 * The <tt>password.rfc2307.*</tt> profiles are <i>format-bound</i>: the LDAP
 * RFC2307 prefixes <tt>{MD5}</tt>, <tt>{SMD5}</tt>, <tt>{SHA}</tt> and
 * <tt>{SSHA}</tt> promise a specific digest algorithm, a single iteration, a
 * specific salt layout and Base64 output, which other LDAP implementations
 * rely on. Configured values of {@value #KEY_ALGORITHM},
 * {@value #KEY_ITERATIONS}, {@value #KEY_SALT_SIZE_BYTES} and
 * {@value #KEY_OUTPUT_TYPE} for these profiles that differ from the
 * built-in value are rejected with an
 * {@link EncryptionInitializationException}. (Programmatic setters of the
 * RFC2307 encryptors are not affected.)
 * </p>
 *
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 *
 * @author The JASYPT team
 *
 */
public final class CryptoPolicy {


    /*
     * Keys
     */

    /** Key for the PBE / digest algorithm: <tt>algorithm</tt>. */
    public static final String KEY_ALGORITHM = "algorithm";
    /** Key for the iteration count: <tt>iterations</tt>. */
    public static final String KEY_ITERATIONS = "iterations";
    /** Key for the salt size in bytes: <tt>saltSizeBytes</tt>. */
    public static final String KEY_SALT_SIZE_BYTES = "saltSizeBytes";
    /** Key for the IV generator type (<tt>none</tt>/<tt>random</tt>): <tt>ivGenerator</tt>. */
    public static final String KEY_IV_GENERATOR = "ivGenerator";
    /** Key for the IV size in bytes: <tt>ivSizeBytes</tt>. */
    public static final String KEY_IV_SIZE_BYTES = "ivSizeBytes";
    /** Key for the secure random algorithm: <tt>secureRandomAlgorithm</tt>. */
    public static final String KEY_SECURE_RANDOM_ALGORITHM = "secureRandomAlgorithm";
    /** Key for the legacy (fallback) list: <tt>legacy</tt>. */
    public static final String KEY_LEGACY = "legacy";
    /** Key for the String output type (<tt>base64</tt>/<tt>hexadecimal</tt>): <tt>outputType</tt>. */
    public static final String KEY_OUTPUT_TYPE = "outputType";


    /*
     * Prefixes and file configuration
     */

    /** Prefix of the system properties (and file entries): <tt>jasypt.crypto.</tt>. */
    public static final String SYSTEM_PROPERTY_PREFIX = "jasypt.crypto.";
    /** Prefix of the environment variables: <tt>JASYPT_CRYPTO_</tt>. */
    public static final String ENVIRONMENT_VARIABLE_PREFIX = "JASYPT_CRYPTO_";
    /** System property with the path of the properties file: <tt>jasypt.crypto.config</tt>. */
    public static final String SYSTEM_PROPERTY_CONFIG = "jasypt.crypto.config";
    /** Name of the classpath resource used as properties file: <tt>jasypt-crypto.properties</tt>. */
    public static final String CONFIG_RESOURCE_NAME = "jasypt-crypto.properties";


    /*
     * Built-in profile names
     */

    /** Profile of <tt>StandardPBEByteEncryptor</tt> and its String/number/pooled variants. */
    public static final String PROFILE_PBE_DEFAULT = "pbe.default";
    /** Profile of the <tt>Basic*Encryptor</tt> util classes (text, binary, numeric). */
    public static final String PROFILE_PBE_BASIC = "pbe.basic";
    /** Profile of the <tt>Strong*Encryptor</tt> util classes (text, binary, numeric). */
    public static final String PROFILE_PBE_STRONG = "pbe.strong";
    /** Profile of the <tt>AES256*Encryptor</tt> util classes (text, binary, numeric). */
    public static final String PROFILE_PBE_AES256 = "pbe.aes256";
    /** Profile of <tt>StandardByteDigester</tt> and its String/pooled variants. */
    public static final String PROFILE_DIGEST_DEFAULT = "digest.default";
    /** Profile of the <tt>Digester</tt> util class (plain, unsalted digest). */
    public static final String PROFILE_DIGEST_PLAIN = "digest.plain";
    /** Profile of <tt>BasicPasswordEncryptor</tt>. */
    public static final String PROFILE_PASSWORD_BASIC = "password.basic";
    /** Profile of <tt>StrongPasswordEncryptor</tt>. */
    public static final String PROFILE_PASSWORD_STRONG = "password.strong";
    /** Profile of <tt>ConfigurablePasswordEncryptor</tt>. */
    public static final String PROFILE_PASSWORD_CONFIGURABLE = "password.configurable";
    /** Profile of <tt>RFC2307MD5PasswordEncryptor</tt> (format-bound). */
    public static final String PROFILE_PASSWORD_RFC2307_MD5 = "password.rfc2307.md5";
    /** Profile of <tt>RFC2307SMD5PasswordEncryptor</tt> (format-bound). */
    public static final String PROFILE_PASSWORD_RFC2307_SMD5 = "password.rfc2307.smd5";
    /** Profile of <tt>RFC2307SHAPasswordEncryptor</tt> (format-bound). */
    public static final String PROFILE_PASSWORD_RFC2307_SHA = "password.rfc2307.sha";
    /** Profile of <tt>RFC2307SSHAPasswordEncryptor</tt> (format-bound). */
    public static final String PROFILE_PASSWORD_RFC2307_SSHA = "password.rfc2307.ssha";
    /** Profile of <tt>RandomSaltGenerator</tt>. */
    public static final String PROFILE_RANDOM_SALT = "random.salt";
    /** Profile of <tt>RandomIvGenerator</tt>. */
    public static final String PROFILE_RANDOM_IV = "random.iv";



    /**
     * <p>
     * Source of configuration values, looked up by name. Implementations must
     * be thread-safe and return <tt>null</tt> for names that are not set.
     * </p>
     * <p>
     * The system property and file sources are asked for names like
     * <tt>jasypt.crypto.pbe.default.iterations</tt>; the environment source is
     * asked for names like <tt>JASYPT_CRYPTO_PBE_DEFAULT_ITERATIONS</tt>.
     * Implementations can be injected in the constructors of
     * {@link CryptoPolicy}, for example in tests.
     * </p>
     *
     * @since 1.9.4
     */
    public static interface PropertySource {

        /**
         * @param name the name of the value.
         * @return the value, or <tt>null</tt> if not set.
         */
        public String get(final String name);

    }


    /**
     * <p>
     * {@link PropertySource} backed by {@link System#getProperty(String)}.
     * </p>
     *
     * @since 1.9.4
     */
    public static final class SystemPropertySource implements PropertySource {

        /**
         * Creates a new instance.
         */
        public SystemPropertySource() {
            super();
        }

        public String get(final String name) {
            try {
                return System.getProperty(name);
            } catch (SecurityException e) {
                // Access denied: skip this source (next precedence level applies)
                return null;
            }
        }

        public String toString() {
            return "system properties";
        }

    }


    /**
     * <p>
     * {@link PropertySource} backed by {@link System#getenv(String)}.
     * </p>
     *
     * @since 1.9.4
     */
    public static final class EnvironmentSource implements PropertySource {

        /**
         * Creates a new instance.
         */
        public EnvironmentSource() {
            super();
        }

        public String get(final String name) {
            try {
                return System.getenv(name);
            } catch (SecurityException e) {
                // Access denied: skip this source (next precedence level applies)
                return null;
            }
        }

        public String toString() {
            return "environment";
        }

    }


    /**
     * <p>
     * {@link PropertySource} backed by a {@link Properties} object (a live
     * view: the object is not copied).
     * </p>
     *
     * @since 1.9.4
     */
    public static final class PropertiesSource implements PropertySource {

        private final Properties properties;
        private final String description;

        /**
         * @param properties the properties (not <tt>null</tt>).
         */
        public PropertiesSource(final Properties properties) {
            this(properties, "properties");
        }

        /**
         * @param properties the properties (not <tt>null</tt>).
         * @param description description of the origin of the properties,
         *        used in error messages (for example a file path).
         */
        public PropertiesSource(final Properties properties, final String description) {
            super();
            if (properties == null) {
                throw new IllegalArgumentException("Properties cannot be null");
            }
            this.properties = properties;
            this.description = description;
        }

        public String get(final String name) {
            return this.properties.getProperty(name);
        }

        public String toString() {
            return this.description;
        }

    }



    /*
     * Default (lazily located and loaded) jasypt-crypto.properties source.
     */
    private static final class ConfigFileSource implements PropertySource {

        private final PropertySource systemProperties;
        private PropertiesSource loaded = null;
        private boolean resolved = false;

        ConfigFileSource(final PropertySource systemProperties) {
            super();
            this.systemProperties = systemProperties;
        }

        public String get(final String name) {
            final PropertiesSource source = getLoaded();
            return (source == null ? null : source.get(name));
        }

        synchronized PropertiesSource getLoaded() {
            if (!this.resolved) {
                this.loaded = load();
                this.resolved = true;
            }
            return this.loaded;
        }

        private PropertiesSource load() {

            final String configPath =
                (this.systemProperties == null ?
                        null : this.systemProperties.get(SYSTEM_PROPERTY_CONFIG));

            if (configPath != null && configPath.trim().length() > 0) {
                final File file = new File(configPath.trim());
                final String description = "file " + file.getPath();
                InputStream in = null;
                try {
                    in = new FileInputStream(file);
                    return new PropertiesSource(loadProperties(in), description);
                } catch (Exception e) {
                    throw new EncryptionInitializationException(
                            "Cannot read jasypt crypto configuration " + description +
                            " (specified by system property \"" + SYSTEM_PROPERTY_CONFIG +
                            "\"): " + e.getMessage(), e);
                } finally {
                    closeQuietly(in);
                }
            }

            InputStream in = null;
            try {
                final ClassLoader contextClassLoader =
                    Thread.currentThread().getContextClassLoader();
                if (contextClassLoader != null) {
                    in = contextClassLoader.getResourceAsStream(CONFIG_RESOURCE_NAME);
                }
                if (in == null) {
                    final ClassLoader ownClassLoader = CryptoPolicy.class.getClassLoader();
                    if (ownClassLoader != null) {
                        in = ownClassLoader.getResourceAsStream(CONFIG_RESOURCE_NAME);
                    } else {
                        in = ClassLoader.getSystemResourceAsStream(CONFIG_RESOURCE_NAME);
                    }
                }
                if (in == null) {
                    return null;
                }
                return new PropertiesSource(
                        loadProperties(in), "classpath resource " + CONFIG_RESOURCE_NAME);
            } catch (SecurityException e) {
                // Access denied: behave as if there were no classpath resource
                return null;
            } catch (Exception e) {
                throw new EncryptionInitializationException(
                        "Cannot read jasypt crypto configuration from classpath resource " +
                        CONFIG_RESOURCE_NAME + ": " + e.getMessage(), e);
            } finally {
                closeQuietly(in);
            }

        }

        public synchronized String toString() {
            if (this.loaded != null) {
                return this.loaded.toString();
            }
            return CONFIG_RESOURCE_NAME;
        }

    }


    private static Properties loadProperties(final InputStream in) throws IOException {
        final Properties properties = new Properties();
        properties.load(in);
        return properties;
    }


    private static void closeQuietly(final InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException e) {
                // ignored
            }
        }
    }



    /*
     * Built-in profiles: values copied from the constants and literals of the
     * consumer classes (see jasypt/docs/crypto-inventory.md). Literal copies are
     * used (instead of references to the consumer constants) so that consumers
     * can reference this class without creating class-initialization cycles;
     * CryptoPolicyTest asserts their equality with the consumer constants.
     */

    private static final class BuiltIn {

        private final AlgorithmProfile profile;
        private final Set<String> keys;

        BuiltIn(final AlgorithmProfile profile, final String[] keys) {
            super();
            this.profile = profile;
            this.keys = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(keys)));
        }

    }

    private static final String[] PBE_KEYS = {
        KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES, KEY_IV_GENERATOR,
        KEY_IV_SIZE_BYTES, KEY_SECURE_RANDOM_ALGORITHM, KEY_LEGACY, KEY_OUTPUT_TYPE
    };

    private static final String[] DIGEST_KEYS = {
        KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES,
        KEY_SECURE_RANDOM_ALGORITHM, KEY_LEGACY, KEY_OUTPUT_TYPE
    };

    private static final String[] PLAIN_DIGEST_KEYS = {
        KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES, KEY_LEGACY
    };

    private static final String[] RFC2307_UNSALTED_KEYS = {
        KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES, KEY_LEGACY, KEY_OUTPUT_TYPE
    };

    private static final String[] RFC2307_SALTED_KEYS = {
        KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES,
        KEY_SECURE_RANDOM_ALGORITHM, KEY_LEGACY, KEY_OUTPUT_TYPE
    };

    private static final String[] RANDOM_KEYS = {
        KEY_SECURE_RANDOM_ALGORITHM
    };

    private static final Set<String> FORMAT_BOUND_KEYS = 
        Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(new String[] {
            KEY_ALGORITHM, KEY_ITERATIONS, KEY_SALT_SIZE_BYTES, KEY_OUTPUT_TYPE
        })));

    private static final Map<String,BuiltIn> BUILT_INS = createBuiltIns();


    private static AlgorithmProfile.Builder pbe(final String name, final String algorithm) {
        // StandardPBEByteEncryptor: DEFAULT_KEY_OBTENTION_ITERATIONS = 1000,
        // DEFAULT_SALT_SIZE_BYTES = 8, DEFAULT_IV_SIZE_BYTES = 16;
        // RandomSaltGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM = "SHA1PRNG";
        // StandardPBEStringEncryptor.DEFAULT_STRING_OUTPUT_TYPE = "base64"
        return AlgorithmProfile.builder(name)
                .algorithm(algorithm)
                .iterations(1000)
                .saltSizeBytes(8)
                .ivGenerator(AlgorithmProfile.IV_GENERATOR_NONE)
                .ivSizeBytes(16)
                .secureRandomAlgorithm("SHA1PRNG")
                .outputType(AlgorithmProfile.OUTPUT_TYPE_BASE64);
    }


    private static AlgorithmProfile.Builder digest(final String name, final String algorithm,
            final int iterations, final int saltSizeBytes, final String secureRandomAlgorithm) {
        // StandardStringDigester.DEFAULT_STRING_OUTPUT_TYPE = "base64"
        return AlgorithmProfile.builder(name)
                .algorithm(algorithm)
                .iterations(iterations)
                .saltSizeBytes(saltSizeBytes)
                .secureRandomAlgorithm(secureRandomAlgorithm)
                .outputType(AlgorithmProfile.OUTPUT_TYPE_BASE64);
    }


    private static void add(final Map<String,BuiltIn> map,
            final AlgorithmProfile.Builder builder, final String[] keys) {
        final AlgorithmProfile profile = builder.build();
        map.put(profile.getName(), new BuiltIn(profile, keys));
    }


    private static Map<String,BuiltIn> createBuiltIns() {

        final Map<String,BuiltIn> map = new LinkedHashMap<String,BuiltIn>();

        // StandardPBEByteEncryptor.DEFAULT_ALGORITHM, NoIvGenerator by default (initialize())
        add(map, pbe(PROFILE_PBE_DEFAULT, "PBEWithMD5AndDES"), PBE_KEYS);
        // Basic{Text,Binary,IntegerNumber,DecimalNumber}Encryptor
        add(map, pbe(PROFILE_PBE_BASIC, "PBEWithMD5AndDES"), PBE_KEYS);
        // Strong{Text,Binary,IntegerNumber,DecimalNumber}Encryptor
        add(map, pbe(PROFILE_PBE_STRONG, "PBEWithMD5AndTripleDES"), PBE_KEYS);
        // AES256{Text,Binary,IntegerNumber,DecimalNumber}Encryptor: algorithm + RandomIvGenerator
        add(map, pbe(PROFILE_PBE_AES256, "PBEWithHMACSHA512AndAES_256")
                    .ivGenerator(AlgorithmProfile.IV_GENERATOR_RANDOM), PBE_KEYS);

        // StandardByteDigester.DEFAULT_ALGORITHM, DEFAULT_ITERATIONS, DEFAULT_SALT_SIZE_BYTES
        add(map, digest(PROFILE_DIGEST_DEFAULT, "MD5", 1000, 8, "SHA1PRNG"), DIGEST_KEYS);
        // Digester: DEFAULT_ALGORITHM, ITERATIONS = 1, SALT_SIZE_BYTES = 0 (byte output)
        add(map, digest(PROFILE_DIGEST_PLAIN, "MD5", 1, 0, null).outputType(null), PLAIN_DIGEST_KEYS);

        // BasicPasswordEncryptor: StandardStringDigester defaults
        add(map, digest(PROFILE_PASSWORD_BASIC, "MD5", 1000, 8, "SHA1PRNG"), DIGEST_KEYS);
        // StrongPasswordEncryptor: SHA-256, 100000 iterations, 16 bytes salt
        add(map, digest(PROFILE_PASSWORD_STRONG, "SHA-256", 100000, 16, "SHA1PRNG"), DIGEST_KEYS);
        // ConfigurablePasswordEncryptor: StandardStringDigester defaults
        // (plainDigest=true switches to 1 iteration / 0 salt in the consumer)
        add(map, digest(PROFILE_PASSWORD_CONFIGURABLE, "MD5", 1000, 8, "SHA1PRNG"), DIGEST_KEYS);

        // RFC2307{MD5,SMD5,SHA,SSHA}PasswordEncryptor
        add(map, digest(PROFILE_PASSWORD_RFC2307_MD5, "MD5", 1, 0, null)
                    .formatBound(true), RFC2307_UNSALTED_KEYS);
        add(map, digest(PROFILE_PASSWORD_RFC2307_SMD5, "MD5", 1, 8, "SHA1PRNG")
                    .formatBound(true), RFC2307_SALTED_KEYS);
        add(map, digest(PROFILE_PASSWORD_RFC2307_SHA, "SHA-1", 1, 0, null)
                    .formatBound(true), RFC2307_UNSALTED_KEYS);
        add(map, digest(PROFILE_PASSWORD_RFC2307_SSHA, "SHA-1", 1, 8, "SHA1PRNG")
                    .formatBound(true), RFC2307_SALTED_KEYS);

        // RandomSaltGenerator / RandomIvGenerator.DEFAULT_SECURE_RANDOM_ALGORITHM
        add(map, AlgorithmProfile.builder(PROFILE_RANDOM_SALT).secureRandomAlgorithm("SHA1PRNG"), RANDOM_KEYS);
        add(map, AlgorithmProfile.builder(PROFILE_RANDOM_IV).secureRandomAlgorithm("SHA1PRNG"), RANDOM_KEYS);

        return Collections.unmodifiableMap(map);

    }



    /*
     * Default instance
     */

    private static final Object LOCK = new Object();
    private static volatile CryptoPolicy defaultInstance = null;

    private static final Logger LOGGER = Logger.getLogger(CryptoPolicy.class.getName());



    private final PropertySource systemProperties;
    private final PropertySource environment;
    private final PropertySource configFile;

    // Ignored-key warnings already logged by this instance (see warnIgnoredSecureRandomAlgorithm)
    private final Set<String> loggedWarnings = Collections.synchronizedSet(new HashSet<String>());



    /**
     * <p>
     * Creates a policy reading system properties, environment variables and
     * the default <tt>jasypt-crypto.properties</tt> file (see the class
     * documentation).
     * </p>
     */
    public CryptoPolicy() {
        this(new SystemPropertySource(), new EnvironmentSource());
    }


    /**
     * <p>
     * Creates a policy reading the specified system property and environment
     * sources. The properties file is located as described in the class
     * documentation, reading <tt>jasypt.crypto.config</tt> from the specified
     * system property source.
     * </p>
     *
     * @param systemProperties the system property source (<tt>null</tt> means
     *        none).
     * @param environment the environment source (<tt>null</tt> means none).
     */
    public CryptoPolicy(final PropertySource systemProperties, final PropertySource environment) {
        super();
        this.systemProperties = systemProperties;
        this.environment = environment;
        this.configFile = new ConfigFileSource(systemProperties);
    }


    /**
     * <p>
     * Creates a policy reading the three specified sources.
     * </p>
     *
     * @param systemProperties the system property source (<tt>null</tt> means
     *        none).
     * @param environment the environment source (<tt>null</tt> means none).
     * @param configFile the source playing the role of the
     *        <tt>jasypt-crypto.properties</tt> file (<tt>null</tt> means none).
     */
    public CryptoPolicy(final PropertySource systemProperties, final PropertySource environment,
            final PropertySource configFile) {
        super();
        this.systemProperties = systemProperties;
        this.environment = environment;
        this.configFile = configFile;
    }



    /**
     * <p>
     * Returns the default policy instance (created lazily, reading system
     * properties, environment variables and the default properties file).
     * </p>
     *
     * @return the default instance.
     */
    public static CryptoPolicy getDefault() {
        CryptoPolicy result = defaultInstance;
        if (result == null) {
            synchronized (LOCK) {
                result = defaultInstance;
                if (result == null) {
                    result = new CryptoPolicy();
                    defaultInstance = result;
                }
            }
        }
        return result;
    }


    /**
     * <p>
     * Resolves the specified profile with the default policy instance.
     * Equivalent to <tt>CryptoPolicy.getDefault().getProfile(profileName)</tt>.
     * </p>
     *
     * @param profileName the profile name (for example <tt>pbe.default</tt>).
     * @return the resolved profile.
     * @throws IllegalArgumentException if the profile does not exist.
     * @throws EncryptionInitializationException if a configured value is
     *         invalid, or the properties file cannot be read.
     */
    public static AlgorithmProfile get(final String profileName) {
        return getDefault().getProfile(profileName);
    }


    /**
     * <p>
     * Discards the default instance, including its cached properties file,
     * so that the next call to {@link #get(String)} or {@link #getDefault()}
     * creates a new one.
     * </p>
     * <p>
     * <b>This method is meant for tests.</b>
     * </p>
     */
    public static void reset() {
        synchronized (LOCK) {
            defaultInstance = null;
        }
    }


    /**
     * <p>
     * Returns the names of all the built-in profiles.
     * </p>
     *
     * @return an unmodifiable Set with the profile names.
     */
    public static Set<String> getProfileNames() {
        return BUILT_INS.keySet();
    }


    /**
     * <p>
     * Returns the built-in (not configured) values of the specified profile.
     * </p>
     *
     * @param profileName the profile name.
     * @return the built-in profile.
     * @throws IllegalArgumentException if the profile does not exist.
     */
    public static AlgorithmProfile getBuiltInProfile(final String profileName) {
        return getBuiltIn(profileName).profile;
    }


    /**
     * <p>
     * Returns the system property name (also used in the properties file)
     * for a key of a profile: <tt>jasypt.crypto.&lt;profile&gt;.&lt;key&gt;</tt>.
     * </p>
     *
     * @param profileName the profile name.
     * @param key the key.
     * @return the system property name.
     */
    public static String toSystemPropertyName(final String profileName, final String key) {
        return SYSTEM_PROPERTY_PREFIX + profileName + "." + key;
    }


    /**
     * <p>
     * Returns the environment variable name for a key of a profile:
     * <tt>JASYPT_CRYPTO_&lt;PROFILE&gt;_&lt;KEY&gt;</tt>, where the profile name
     * is upper-cased with <tt>.</tt> and <tt>-</tt> replaced by <tt>_</tt>,
     * and the camelCase key is converted to UPPER_SNAKE case. For example,
     * profile <tt>password.rfc2307.ssha</tt> and key <tt>saltSizeBytes</tt>
     * give <tt>JASYPT_CRYPTO_PASSWORD_RFC2307_SSHA_SALT_SIZE_BYTES</tt>.
     * </p>
     *
     * @param profileName the profile name.
     * @param key the key.
     * @return the environment variable name.
     */
    public static String toEnvironmentVariableName(final String profileName, final String key) {
        final String profilePart =
            profileName.replace('.', '_').replace('-', '_').toUpperCase(Locale.ENGLISH);
        final StringBuffer keyPart = new StringBuffer();
        for (int i = 0; i < key.length(); i++) {
            final char c = key.charAt(i);
            if (i > 0 && Character.isUpperCase(c)) {
                final char previous = key.charAt(i - 1);
                if (Character.isLowerCase(previous) || Character.isDigit(previous)) {
                    keyPart.append('_');
                }
            }
            keyPart.append(c);
        }
        return ENVIRONMENT_VARIABLE_PREFIX + profilePart + "_" +
               keyPart.toString().toUpperCase(Locale.ENGLISH);
    }


    /**
     * <p>
     * Parses a legacy list: comma-separated entries of the form
     * <tt>algorithm[:iterations[:ivGenerator]]</tt>. Entries and their
     * components are trimmed and empty entries are ignored, so an empty (or
     * blank) value gives an empty list.
     * </p>
     * <ul>
     *   <li><tt>iterations</tt> is a positive integer. It may be left empty
     *       only when an <tt>ivGenerator</tt> component follows
     *       (<tt>algorithm::ivGenerator</tt>); an absent or empty iteration
     *       count means the iteration count of the profile (primary).</li>
     *   <li><tt>ivGenerator</tt> is <tt>none</tt> or <tt>random</tt>
     *       (case-insensitive, the vocabulary of the {@value #KEY_IV_GENERATOR}
     *       key). An absent IV generator means the IV generator of the
     *       primary configuration. It is only accepted by profiles that have
     *       the {@value #KEY_IV_GENERATOR} key (the <tt>pbe.*</tt>
     *       profiles); {@link #getProfile(String)} rejects it for the other
     *       profiles.</li>
     * </ul>
     *
     * @param value the text to parse (<tt>null</tt> gives an empty list).
     * @return an unmodifiable list of legacy entries.
     * @throws IllegalArgumentException if an entry is malformed (empty
     *         algorithm, iteration count not a positive integer, IV generator
     *         not <tt>none</tt> or <tt>random</tt>, or more than three
     *         components).
     */
    public static List<AlgorithmProfile.LegacyAlgorithm> parseLegacy(final String value) {
        if (value == null) {
            return Collections.<AlgorithmProfile.LegacyAlgorithm>emptyList();
        }
        final List<AlgorithmProfile.LegacyAlgorithm> result =
            new ArrayList<AlgorithmProfile.LegacyAlgorithm>();
        final String[] entries = value.split(",");
        for (int i = 0; i < entries.length; i++) {
            final String entry = entries[i].trim();
            if (entry.length() == 0) {
                continue;
            }
            result.add(parseLegacyEntry(entry));
        }
        if (result.isEmpty()) {
            return Collections.<AlgorithmProfile.LegacyAlgorithm>emptyList();
        }
        return Collections.unmodifiableList(result);
    }


    private static AlgorithmProfile.LegacyAlgorithm parseLegacyEntry(final String entry) {

        final String[] components = entry.split(":", -1);
        if (components.length > 3) {
            throw new IllegalArgumentException(
                    "Legacy entry \"" + entry + "\" has too many components " +
                    "(expected algorithm[:iterations[:ivGenerator]])");
        }

        final String algorithm = components[0].trim();
        if (algorithm.length() == 0) {
            throw new IllegalArgumentException(
                    "Legacy entry \"" + entry + "\" has an empty algorithm");
        }

        Integer iterations = null;
        if (components.length > 1) {
            final String iterationsStr = components[1].trim();
            // Empty iterations: only before an IV generator (algorithm::iv)
            if (iterationsStr.length() > 0 || components.length < 3) {
                final int parsed;
                try {
                    parsed = Integer.parseInt(iterationsStr);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(
                            "Legacy entry \"" + entry + "\" has a non-numeric iteration count");
                }
                if (parsed < 1) {
                    throw new IllegalArgumentException(
                            "Legacy entry \"" + entry + "\" has an iteration count lower than 1");
                }
                iterations = Integer.valueOf(parsed);
            }
        }

        String ivGenerator = null;
        if (components.length > 2) {
            final String ivGeneratorStr = components[2].trim();
            if (AlgorithmProfile.IV_GENERATOR_NONE.equalsIgnoreCase(ivGeneratorStr)) {
                ivGenerator = AlgorithmProfile.IV_GENERATOR_NONE;
            } else if (AlgorithmProfile.IV_GENERATOR_RANDOM.equalsIgnoreCase(ivGeneratorStr)) {
                ivGenerator = AlgorithmProfile.IV_GENERATOR_RANDOM;
            } else {
                throw new IllegalArgumentException(
                        "Legacy entry \"" + entry + "\" has an invalid IV generator \"" +
                        ivGeneratorStr + "\" (must be one of [" + AlgorithmProfile.IV_GENERATOR_NONE +
                        ", " + AlgorithmProfile.IV_GENERATOR_RANDOM + "])");
            }
        }

        return new AlgorithmProfile.LegacyAlgorithm(algorithm, iterations, ivGenerator);

    }



    private static BuiltIn getBuiltIn(final String profileName) {
        if (profileName == null) {
            throw new IllegalArgumentException("Profile name cannot be null");
        }
        final BuiltIn builtIn = BUILT_INS.get(profileName);
        if (builtIn == null) {
            throw new IllegalArgumentException(
                    "Unknown crypto policy profile \"" + profileName + "\". " +
                    "Known profiles are: " + BUILT_INS.keySet());
        }
        return builtIn;
    }



    /*
     * A configured value and a description of where it comes from.
     */
    private static final class ConfiguredValue {

        final String value;
        final String origin;

        ConfiguredValue(final String value, final String origin) {
            this.value = value;
            this.origin = origin;
        }

    }


    private ConfiguredValue lookup(final String profileName, final String key) {

        final String propertyName = toSystemPropertyName(profileName, key);

        if (this.systemProperties != null) {
            final String value = this.systemProperties.get(propertyName);
            if (value != null) {
                return new ConfiguredValue(value, "system property \"" + propertyName + "\"");
            }
        }

        if (this.environment != null) {
            final String envName = toEnvironmentVariableName(profileName, key);
            final String value = this.environment.get(envName);
            if (value != null) {
                return new ConfiguredValue(value, "environment variable \"" + envName + "\"");
            }
        }

        if (this.configFile != null) {
            final String value = this.configFile.get(propertyName);
            if (value != null) {
                return new ConfiguredValue(
                        value, "property \"" + propertyName + "\" of " + this.configFile);
            }
        }

        return null;

    }


    private static EncryptionInitializationException invalid(
            final String profileName, final String key, final ConfiguredValue configured,
            final String reason) {
        return new EncryptionInitializationException(
                "Invalid value \"" + configured.value + "\" for key \"" + key +
                "\" of crypto policy profile \"" + profileName + "\" (from " +
                configured.origin + "): " + reason);
    }


    private static String parseName(final String profileName, final String key,
            final ConfiguredValue configured) {
        final String value = configured.value.trim();
        if (value.length() == 0) {
            throw invalid(profileName, key, configured, "value cannot be empty");
        }
        return value;
    }


    private static int parseInt(final String profileName, final String key,
            final ConfiguredValue configured, final int minimum) {
        final int value;
        try {
            value = Integer.parseInt(configured.value.trim());
        } catch (NumberFormatException e) {
            throw invalid(profileName, key, configured, "value is not an integer number");
        }
        if (value < minimum) {
            throw invalid(profileName, key, configured,
                    "value must be greater than or equal to " + minimum);
        }
        return value;
    }


    private static String parseChoice(final String profileName, final String key,
            final ConfiguredValue configured, final String[] choices) {
        final String value = configured.value.trim();
        for (int i = 0; i < choices.length; i++) {
            if (choices[i].equalsIgnoreCase(value)) {
                return choices[i];
            }
        }
        throw invalid(profileName, key, configured,
                "value must be one of " + Arrays.asList(choices));
    }


    private static void checkFormatBound(final String profileName, final String key,
            final ConfiguredValue configured, final boolean equalToBuiltIn,
            final Object builtInValue) {
        if (!equalToBuiltIn) {
            throw new EncryptionInitializationException(
                    "Crypto policy profile \"" + profileName + "\" is format-bound: key \"" +
                    key + "\" cannot be changed from \"" + builtInValue + "\" to \"" +
                    configured.value + "\" (from " + configured.origin + "). The LDAP " +
                    "RFC2307 {MD5}, {SMD5}, {SHA} and {SSHA} prefixes mandate a specific " +
                    "digest algorithm, a single iteration, a specific salt size and Base64 " +
                    "output; changing them would produce values that other RFC2307 " +
                    "implementations cannot verify.");
        }
    }



    /*
     * The IV generator component of a legacy entry only applies to profiles
     * with an IV generator (pbe.*): digesters have no IV, so the component is
     * rejected rather than silently ignored.
     */
    private static void checkNoLegacyIvGenerator(final String profileName, final String key,
            final ConfiguredValue configured, final List<AlgorithmProfile.LegacyAlgorithm> legacy) {
        for (int i = 0; i < legacy.size(); i++) {
            final AlgorithmProfile.LegacyAlgorithm entry = legacy.get(i);
            if (entry.hasIvGenerator()) {
                throw invalid(profileName, key, configured,
                        "legacy entry \"" + entry + "\" has an IV generator component, which " +
                        "only applies to profiles with the \"" + KEY_IV_GENERATOR + "\" key " +
                        "(pbe.*); use algorithm[:iterations] entries");
            }
        }
    }


    private static boolean isDigestOrPasswordProfile(final String profileName) {
        return profileName.startsWith("digest.") || profileName.startsWith("password.");
    }


    /*
     * random.salt is the single authoritative source for salt generation
     * (same choice as the PBE encryptors), so the secureRandomAlgorithm key of
     * a digest/password profile is validated but not used: make that visible.
     * Logged once per instance, profile, source and value, as profiles are
     * resolved every time a digester is initialized.
     */
    private void warnIgnoredSecureRandomAlgorithm(final String profileName,
            final ConfiguredValue configured, final String value) {
        if (!LOGGER.isLoggable(Level.WARNING)) {
            return;
        }
        final String dedupKey = profileName + '\u0000' + configured.origin + '\u0000' + value;
        if (!this.loggedWarnings.add(dedupKey)) {
            return;
        }
        LOGGER.warning(
                "Key \"" + KEY_SECURE_RANDOM_ALGORITHM + "\" of crypto policy profile \"" +
                profileName + "\" is set to \"" + value + "\" (from " + configured.origin +
                ") but is not used to generate salts: the SecureRandom algorithm of the " +
                "default salt generator comes from the \"" + PROFILE_RANDOM_SALT +
                "\" profile (" + toSystemPropertyName(PROFILE_RANDOM_SALT, KEY_SECURE_RANDOM_ALGORITHM) +
                "), which is authoritative for salt generation. Configure that key instead.");
    }



    /**
     * <p>
     * Resolves the specified profile, applying the configured values (see the
     * class documentation for the precedence) over the built-in values.
     * </p>
     *
     * @param profileName the profile name (for example <tt>pbe.default</tt>).
     * @return the resolved profile.
     * @throws IllegalArgumentException if the profile does not exist.
     * @throws EncryptionInitializationException if a configured value is
     *         invalid, a format-bound value is overridden, or the properties
     *         file cannot be read.
     */
    public AlgorithmProfile getProfile(final String profileName) {

        final BuiltIn builtIn = getBuiltIn(profileName);
        final AlgorithmProfile defaults = builtIn.profile;
        final AlgorithmProfile.Builder builder = defaults.toBuilder();
        final boolean formatBound = defaults.isFormatBound();

        final String[] allKeys = PBE_KEYS;
        for (int i = 0; i < allKeys.length; i++) {

            final String key = allKeys[i];
            if (!builtIn.keys.contains(key)) {
                continue;
            }

            final ConfiguredValue configured = lookup(profileName, key);
            if (configured == null) {
                continue;
            }

            final boolean checkFormat = formatBound && FORMAT_BOUND_KEYS.contains(key);

            if (KEY_ALGORITHM.equals(key)) {
                final String value = parseName(profileName, key, configured);
                if (checkFormat) {
                    checkFormatBound(profileName, key, configured,
                            value.equalsIgnoreCase(defaults.getAlgorithm()), defaults.getAlgorithm());
                } else {
                    builder.algorithm(value);
                }
            } else if (KEY_ITERATIONS.equals(key)) {
                final int value = parseInt(profileName, key, configured, 1);
                if (checkFormat) {
                    checkFormatBound(profileName, key, configured,
                            value == defaults.getIterations(), Integer.valueOf(defaults.getIterations()));
                } else {
                    builder.iterations(value);
                }
            } else if (KEY_SALT_SIZE_BYTES.equals(key)) {
                final int value = parseInt(profileName, key, configured, 0);
                if (checkFormat) {
                    checkFormatBound(profileName, key, configured,
                            value == defaults.getSaltSizeBytes(), Integer.valueOf(defaults.getSaltSizeBytes()));
                } else {
                    builder.saltSizeBytes(value);
                }
            } else if (KEY_IV_GENERATOR.equals(key)) {
                builder.ivGenerator(
                        parseChoice(profileName, key, configured,
                                new String[] {AlgorithmProfile.IV_GENERATOR_NONE, AlgorithmProfile.IV_GENERATOR_RANDOM}));
            } else if (KEY_IV_SIZE_BYTES.equals(key)) {
                builder.ivSizeBytes(parseInt(profileName, key, configured, 0));
            } else if (KEY_SECURE_RANDOM_ALGORITHM.equals(key)) {
                final String value = parseName(profileName, key, configured);
                builder.secureRandomAlgorithm(value);
                if (isDigestOrPasswordProfile(profileName)) {
                    warnIgnoredSecureRandomAlgorithm(profileName, configured, value);
                }
            } else if (KEY_LEGACY.equals(key)) {
                final List<AlgorithmProfile.LegacyAlgorithm> legacy;
                try {
                    legacy = parseLegacy(configured.value);
                } catch (IllegalArgumentException e) {
                    throw invalid(profileName, key, configured, e.getMessage());
                }
                if (!builtIn.keys.contains(KEY_IV_GENERATOR)) {
                    checkNoLegacyIvGenerator(profileName, key, configured, legacy);
                }
                builder.legacyAlgorithms(legacy);
            } else if (KEY_OUTPUT_TYPE.equals(key)) {
                final String value =
                    parseChoice(profileName, key, configured,
                            new String[] {AlgorithmProfile.OUTPUT_TYPE_BASE64, AlgorithmProfile.OUTPUT_TYPE_HEXADECIMAL});
                if (checkFormat) {
                    checkFormatBound(profileName, key, configured,
                            value.equals(defaults.getOutputType()), defaults.getOutputType());
                } else {
                    builder.outputType(value);
                }
            }

        }

        return builder.build();

    }

}
