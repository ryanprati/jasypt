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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import junit.framework.TestCase;

import org.jasypt.digest.ByteDigester;
import org.jasypt.digest.PooledByteDigester;
import org.jasypt.digest.PooledStringDigester;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.StringDigester;
import org.jasypt.encryption.BigDecimalEncryptor;
import org.jasypt.encryption.BigIntegerEncryptor;
import org.jasypt.encryption.ByteEncryptor;
import org.jasypt.encryption.StringEncryptor;
import org.jasypt.encryption.pbe.PooledPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.PooledPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.PooledPBEByteEncryptor;
import org.jasypt.encryption.pbe.PooledPBEStringEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.intf.service.JasyptStatelessService;
import org.jasypt.iv.ByteArrayFixedIvGenerator;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.NoIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.iv.StringFixedIvGenerator;
import org.jasypt.registry.AlgorithmRegistry;
import org.jasypt.salt.ByteArrayFixedSaltGenerator;
import org.jasypt.salt.FixedByteArraySaltGenerator;
import org.jasypt.salt.FixedStringSaltGenerator;
import org.jasypt.salt.RandomSaltGenerator;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;
import org.jasypt.salt.ZeroSaltGenerator;
import org.jasypt.util.binary.AES256BinaryEncryptor;
import org.jasypt.util.binary.BasicBinaryEncryptor;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.binary.StrongBinaryEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.numeric.AES256DecimalNumberEncryptor;
import org.jasypt.util.numeric.AES256IntegerNumberEncryptor;
import org.jasypt.util.numeric.BasicDecimalNumberEncryptor;
import org.jasypt.util.numeric.BasicIntegerNumberEncryptor;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.numeric.StrongDecimalNumberEncryptor;
import org.jasypt.util.numeric.StrongIntegerNumberEncryptor;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307MD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SHAPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SMD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SSHAPasswordEncryptor;
import org.jasypt.util.text.AES256TextEncryptor;
import org.jasypt.util.text.BasicTextEncryptor;
import org.jasypt.util.text.StrongTextEncryptor;
import org.jasypt.util.text.TextEncryptor;

/**
 * <p>
 * Cross-cutting sweep (Testing Strategy 4): with a
 * {@link RecordingCryptoProvider} installed as the global default
 * ({@link CryptoProviders#setDefault(CryptoProvider)}), every util,
 * Standard and Pooled class of the core (plus the random generators,
 * {@link AlgorithmRegistry} and {@link JasyptStatelessService}) is
 * instantiated fresh and exercised, and the Cipher, SecretKeyFactory,
 * MessageDigest and SecureRandom requests (plus createPBEParameterSpec and
 * getAlgorithms) it must make are asserted to have been recorded, with the
 * built-in algorithm of its profile. Requests for any other algorithm fail
 * the sweep too.
 * </p>
 * <p>
 * The sweep is self-maintaining: {@link #testSweepCoversEveryCryptoConsumer()}
 * scans the compiled main classes and fails if a public concrete class
 * implementing one of the encryptor / digester / generator interfaces, or
 * referencing <tt>CryptoProviders</tt> or a Standard/Random crypto class, is
 * neither swept nor explicitly exempted (with a reason).
 * </p>
 * <p>
 * Static protection against direct JCA calls is the forbiddenapis guard
 * (<tt>jasypt/src/build/crypto-signatures.txt</tt>); this test proves the
 * runtime routing.
 * </p>
 */
public class CryptoProviderSweepTest extends TestCase {

    private static final String PASSWORD = "sweep-password";
    private static final String MESSAGE = "sweep message";
    private static final int POOL_SIZE = 2;

    private static final String SHA1PRNG = "SHA1PRNG";
    private static final String PBE_DEFAULT = "PBEWithMD5AndDES";
    private static final String PBE_BASIC = "PBEWithMD5AndDES";
    private static final String PBE_STRONG = "PBEWithMD5AndTripleDES";
    private static final String PBE_AES256 = "PBEWithHMACSHA512AndAES_256";

    private static final String CIPHER = RecordingCryptoProvider.GET_CIPHER;
    private static final String SKF = RecordingCryptoProvider.GET_SECRET_KEY_FACTORY;
    private static final String MD = RecordingCryptoProvider.GET_MESSAGE_DIGEST;
    private static final String SR = RecordingCryptoProvider.GET_SECURE_RANDOM;
    private static final String SPEC = RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC;
    private static final String ALGORITHMS = RecordingCryptoProvider.GET_ALGORITHMS;

    /** Every SPI method whose algorithm argument the sweep checks. */
    private static final String[] PRIMITIVE_METHODS = new String[] { CIPHER, SKF, MD, SR, ALGORITHMS };

    /** Interfaces whose public concrete implementations must be swept or exempted. */
    private static final Class<?>[] CRYPTO_INTERFACES = new Class<?>[] {
        ByteEncryptor.class, StringEncryptor.class, BigIntegerEncryptor.class, BigDecimalEncryptor.class,
        ByteDigester.class, StringDigester.class,
        TextEncryptor.class, BinaryEncryptor.class,
        IntegerNumberEncryptor.class, DecimalNumberEncryptor.class,
        PasswordEncryptor.class, SaltGenerator.class, IvGenerator.class
    };

    /**
     * Class-file references (internal names, prefixes allowed) that make a
     * public class a crypto consumer even if it implements none of the
     * interfaces above (for example a static utility or a service facade).
     */
    private static final String[] CRYPTO_REFERENCES = new String[] {
        "org/jasypt/crypto/CryptoProviders",
        "org/jasypt/encryption/pbe/StandardPBE",
        "org/jasypt/encryption/pbe/PooledPBE",
        "org/jasypt/digest/StandardByteDigester",
        "org/jasypt/digest/StandardStringDigester",
        "org/jasypt/digest/PooledByteDigester",
        "org/jasypt/digest/PooledStringDigester",
        "org/jasypt/salt/RandomSaltGenerator",
        "org/jasypt/iv/RandomIvGenerator"
    };

    /** Classes that match the scan but do no crypto, with the reason. */
    private static final Map<Class<?>,String> EXEMPT = new LinkedHashMap<Class<?>,String>();
    static {
        final String fixedSalt = "returns a caller-supplied/fixed salt, requests no SecureRandom";
        EXEMPT.put(ZeroSaltGenerator.class, "returns an all-zero salt, requests no SecureRandom");
        EXEMPT.put(StringFixedSaltGenerator.class, fixedSalt);
        EXEMPT.put(ByteArrayFixedSaltGenerator.class, fixedSalt);
        EXEMPT.put(FixedStringSaltGenerator.class, fixedSalt + " (deprecated)");
        EXEMPT.put(FixedByteArraySaltGenerator.class, fixedSalt + " (deprecated)");
        EXEMPT.put(NoIvGenerator.class, "returns no IV, requests no SecureRandom");
        EXEMPT.put(StringFixedIvGenerator.class, "returns a caller-supplied IV, requests no SecureRandom");
        EXEMPT.put(ByteArrayFixedIvGenerator.class, "returns a caller-supplied IV, requests no SecureRandom");
    }


    /**
     * One swept class: how to exercise it and which requests it must make.
     */
    private abstract static class Sweep {

        final Class<?> type;
        private final List<String[]> required = new ArrayList<String[]>();
        private final Map<String,Set<String>> allowed = new LinkedHashMap<String,Set<String>>();

        Sweep(final Class<?> type) {
            this.type = type;
        }

        /** The class must request {@code method(algorithm)} at least {@code min} times. */
        Sweep requires(final String method, final String algorithm, final int min) {
            this.required.add(new String[] { method, algorithm, String.valueOf(min) });
            return allows(method, algorithm);
        }

        Sweep requires(final String method, final String algorithm) {
            return requires(method, algorithm, 1);
        }

        /** The class may (but need not) request {@code method(algorithm)}. */
        Sweep allows(final String method, final String algorithm) {
            Set<String> algorithms = this.allowed.get(method);
            if (algorithms == null) {
                algorithms = new TreeSet<String>();
                this.allowed.put(method, algorithms);
            }
            if (algorithm != null) {
                algorithms.add(algorithm);
            }
            return this;
        }

        /** PBE encryptor: SecretKeyFactory, 2 Ciphers and a parameter spec per operation, per member. */
        Sweep pbe(final String algorithm, final boolean randomIv, final int members) {
            requires(SKF, algorithm, members);
            requires(CIPHER, algorithm, 2 * members);
            requires(SPEC, null, 2 * members);
            // Default RandomSaltGenerator (+ RandomIvGenerator), random.salt / random.iv profiles
            requires(SR, SHA1PRNG, randomIv? 2 : 1);
            return this;
        }

        /** Salted digester: one MessageDigest per member plus the default RandomSaltGenerator. */
        Sweep digest(final String algorithm, final int members) {
            requires(MD, algorithm, members);
            return requires(SR, SHA1PRNG);
        }

        /** Unsalted digester: MessageDigest only (a salt generator may still be created). */
        Sweep unsaltedDigest(final String algorithm) {
            requires(MD, algorithm);
            return allows(SR, SHA1PRNG);
        }

        abstract void exercise() throws Exception;

        void verify(final RecordingCryptoProvider recorder) {
            final String label = this.type.getName() + " " + recorder.getCalls();
            assertFalse(label + ": no crypto request recorded", recorder.getCalls().isEmpty());
            final Iterator<String[]> requiredIter = this.required.iterator();
            while (requiredIter.hasNext()) {
                final String[] req = requiredIter.next();
                final int min = Integer.parseInt(req[2]);
                int count = 0;
                final Iterator<RecordingCryptoProvider.Call> calls = recorder.getCalls(req[0]).iterator();
                while (calls.hasNext()) {
                    final RecordingCryptoProvider.Call call = calls.next();
                    if (req[1] == null || req[1].equals(call.getAlgorithm())) {
                        count++;
                    }
                }
                assertTrue(label + ": expected at least " + min + " x " + req[0] + "(" + req[1]
                        + "), got " + count, count >= min);
            }
            // No request for an SPI method or an algorithm the class should not use
            final Iterator<RecordingCryptoProvider.Call> all = recorder.getCalls().iterator();
            while (all.hasNext()) {
                final RecordingCryptoProvider.Call call = all.next();
                final Set<String> algorithms = this.allowed.get(call.getMethod());
                assertNotNull(label + ": unexpected " + call, algorithms);
                if (Arrays.asList(PRIMITIVE_METHODS).contains(call.getMethod())) {
                    assertTrue(label + ": unexpected algorithm in " + call,
                            algorithms.contains(call.getAlgorithm()));
                }
            }
        }

    }


    protected void setUp() throws Exception {
        super.setUp();
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        CryptoProviders.setDefault(null);
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    private static void assertRoundTrip(final Object expected, final Object decrypted) {
        if (expected instanceof byte[]) {
            assertTrue(Arrays.equals((byte[]) expected, (byte[]) decrypted));
        } else {
            assertEquals(expected, decrypted);
        }
    }


    private static List<Sweep> sweeps() {

        final List<Sweep> result = new ArrayList<Sweep>();

        // ---- util.text / util.binary / util.numeric (pbe.basic, pbe.strong, pbe.aes256)

        result.add(new Sweep(BasicTextEncryptor.class) {
            void exercise() {
                final BasicTextEncryptor e = new BasicTextEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(MESSAGE, e.decrypt(e.encrypt(MESSAGE)));
            }
        }.pbe(PBE_BASIC, false, 1));
        result.add(new Sweep(StrongTextEncryptor.class) {
            void exercise() {
                final StrongTextEncryptor e = new StrongTextEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(MESSAGE, e.decrypt(e.encrypt(MESSAGE)));
            }
        }.pbe(PBE_STRONG, false, 1));
        result.add(new Sweep(AES256TextEncryptor.class) {
            void exercise() {
                final AES256TextEncryptor e = new AES256TextEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(MESSAGE, e.decrypt(e.encrypt(MESSAGE)));
            }
        }.pbe(PBE_AES256, true, 1));

        final byte[] binary = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        result.add(new Sweep(BasicBinaryEncryptor.class) {
            void exercise() {
                final BasicBinaryEncryptor e = new BasicBinaryEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(binary, e.decrypt(e.encrypt(binary)));
            }
        }.pbe(PBE_BASIC, false, 1));
        result.add(new Sweep(StrongBinaryEncryptor.class) {
            void exercise() {
                final StrongBinaryEncryptor e = new StrongBinaryEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(binary, e.decrypt(e.encrypt(binary)));
            }
        }.pbe(PBE_STRONG, false, 1));
        result.add(new Sweep(AES256BinaryEncryptor.class) {
            void exercise() {
                final AES256BinaryEncryptor e = new AES256BinaryEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(binary, e.decrypt(e.encrypt(binary)));
            }
        }.pbe(PBE_AES256, true, 1));

        final BigInteger integer = new BigInteger("-1234567890123456789");
        result.add(new Sweep(BasicIntegerNumberEncryptor.class) {
            void exercise() {
                final BasicIntegerNumberEncryptor e = new BasicIntegerNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(integer, e.decrypt(e.encrypt(integer)));
            }
        }.pbe(PBE_BASIC, false, 1));
        result.add(new Sweep(StrongIntegerNumberEncryptor.class) {
            void exercise() {
                final StrongIntegerNumberEncryptor e = new StrongIntegerNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(integer, e.decrypt(e.encrypt(integer)));
            }
        }.pbe(PBE_STRONG, false, 1));
        result.add(new Sweep(AES256IntegerNumberEncryptor.class) {
            void exercise() {
                final AES256IntegerNumberEncryptor e = new AES256IntegerNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(integer, e.decrypt(e.encrypt(integer)));
            }
        }.pbe(PBE_AES256, true, 1));

        final BigDecimal decimal = new BigDecimal("-12345.678901");
        result.add(new Sweep(BasicDecimalNumberEncryptor.class) {
            void exercise() {
                final BasicDecimalNumberEncryptor e = new BasicDecimalNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(decimal, e.decrypt(e.encrypt(decimal)));
            }
        }.pbe(PBE_BASIC, false, 1));
        result.add(new Sweep(StrongDecimalNumberEncryptor.class) {
            void exercise() {
                final StrongDecimalNumberEncryptor e = new StrongDecimalNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(decimal, e.decrypt(e.encrypt(decimal)));
            }
        }.pbe(PBE_STRONG, false, 1));
        result.add(new Sweep(AES256DecimalNumberEncryptor.class) {
            void exercise() {
                final AES256DecimalNumberEncryptor e = new AES256DecimalNumberEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(decimal, e.decrypt(e.encrypt(decimal)));
            }
        }.pbe(PBE_AES256, true, 1));

        // ---- util.digest / util.password (digest.plain, password.*)

        result.add(new Sweep(Digester.class) {
            void exercise() {
                final byte[] digest = new Digester().digest(binary);
                assertTrue(Arrays.equals(digest, new Digester().digest(binary)));
            }
        }.unsaltedDigest("MD5"));
        result.add(new Sweep(BasicPasswordEncryptor.class) {
            void exercise() {
                final BasicPasswordEncryptor e = new BasicPasswordEncryptor();
                assertTrue(e.checkPassword(PASSWORD, e.encryptPassword(PASSWORD)));
            }
        }.digest("MD5", 1));
        result.add(new Sweep(StrongPasswordEncryptor.class) {
            void exercise() {
                final StrongPasswordEncryptor e = new StrongPasswordEncryptor();
                assertTrue(e.checkPassword(PASSWORD, e.encryptPassword(PASSWORD)));
            }
        }.digest("SHA-256", 1));
        result.add(new Sweep(ConfigurablePasswordEncryptor.class) {
            void exercise() {
                final ConfigurablePasswordEncryptor e = new ConfigurablePasswordEncryptor();
                assertTrue(e.checkPassword(PASSWORD, e.encryptPassword(PASSWORD)));
            }
        }.digest("MD5", 1));
        result.add(new Sweep(RFC2307MD5PasswordEncryptor.class) {
            void exercise() {
                final RFC2307MD5PasswordEncryptor e = new RFC2307MD5PasswordEncryptor();
                final String encrypted = e.encryptPassword(PASSWORD);
                assertTrue(encrypted.startsWith("{MD5}"));
                assertTrue(e.checkPassword(PASSWORD, encrypted));
            }
        }.unsaltedDigest("MD5"));
        result.add(new Sweep(RFC2307SMD5PasswordEncryptor.class) {
            void exercise() {
                final RFC2307SMD5PasswordEncryptor e = new RFC2307SMD5PasswordEncryptor();
                final String encrypted = e.encryptPassword(PASSWORD);
                assertTrue(encrypted.startsWith("{SMD5}"));
                assertTrue(e.checkPassword(PASSWORD, encrypted));
            }
        }.digest("MD5", 1));
        result.add(new Sweep(RFC2307SHAPasswordEncryptor.class) {
            void exercise() {
                final RFC2307SHAPasswordEncryptor e = new RFC2307SHAPasswordEncryptor();
                final String encrypted = e.encryptPassword(PASSWORD);
                assertTrue(encrypted.startsWith("{SHA}"));
                assertTrue(e.checkPassword(PASSWORD, encrypted));
            }
        }.unsaltedDigest("SHA-1"));
        result.add(new Sweep(RFC2307SSHAPasswordEncryptor.class) {
            void exercise() {
                final RFC2307SSHAPasswordEncryptor e = new RFC2307SSHAPasswordEncryptor();
                final String encrypted = e.encryptPassword(PASSWORD);
                assertTrue(encrypted.startsWith("{SSHA}"));
                assertTrue(e.checkPassword(PASSWORD, encrypted));
            }
        }.digest("SHA-1", 1));

        // ---- encryption.pbe Standard / Pooled (pbe.default)

        result.add(new Sweep(StandardPBEByteEncryptor.class) {
            void exercise() {
                final StandardPBEByteEncryptor e = new StandardPBEByteEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(binary, e.decrypt(e.encrypt(binary)));
            }
        }.pbe(PBE_DEFAULT, false, 1));
        result.add(new Sweep(StandardPBEStringEncryptor.class) {
            void exercise() {
                final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(MESSAGE, e.decrypt(e.encrypt(MESSAGE)));
            }
        }.pbe(PBE_DEFAULT, false, 1));
        result.add(new Sweep(StandardPBEBigIntegerEncryptor.class) {
            void exercise() {
                final StandardPBEBigIntegerEncryptor e = new StandardPBEBigIntegerEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(integer, e.decrypt(e.encrypt(integer)));
            }
        }.pbe(PBE_DEFAULT, false, 1));
        result.add(new Sweep(StandardPBEBigDecimalEncryptor.class) {
            void exercise() {
                final StandardPBEBigDecimalEncryptor e = new StandardPBEBigDecimalEncryptor();
                e.setPassword(PASSWORD);
                assertRoundTrip(decimal, e.decrypt(e.encrypt(decimal)));
            }
        }.pbe(PBE_DEFAULT, false, 1));

        // Pools: one round trip per member (round robin)
        result.add(new Sweep(PooledPBEByteEncryptor.class) {
            void exercise() {
                final PooledPBEByteEncryptor e = new PooledPBEByteEncryptor();
                e.setPoolSize(POOL_SIZE);
                e.setPassword(PASSWORD);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertRoundTrip(binary, e.decrypt(e.encrypt(binary)));
                }
            }
        }.pbe(PBE_DEFAULT, false, POOL_SIZE));
        result.add(new Sweep(PooledPBEStringEncryptor.class) {
            void exercise() {
                final PooledPBEStringEncryptor e = new PooledPBEStringEncryptor();
                e.setPoolSize(POOL_SIZE);
                e.setPassword(PASSWORD);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertRoundTrip(MESSAGE, e.decrypt(e.encrypt(MESSAGE)));
                }
            }
        }.pbe(PBE_DEFAULT, false, POOL_SIZE));
        result.add(new Sweep(PooledPBEBigIntegerEncryptor.class) {
            void exercise() {
                final PooledPBEBigIntegerEncryptor e = new PooledPBEBigIntegerEncryptor();
                e.setPoolSize(POOL_SIZE);
                e.setPassword(PASSWORD);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertRoundTrip(integer, e.decrypt(e.encrypt(integer)));
                }
            }
        }.pbe(PBE_DEFAULT, false, POOL_SIZE));
        result.add(new Sweep(PooledPBEBigDecimalEncryptor.class) {
            void exercise() {
                final PooledPBEBigDecimalEncryptor e = new PooledPBEBigDecimalEncryptor();
                e.setPoolSize(POOL_SIZE);
                e.setPassword(PASSWORD);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertRoundTrip(decimal, e.decrypt(e.encrypt(decimal)));
                }
            }
        }.pbe(PBE_DEFAULT, false, POOL_SIZE));

        // ---- digest Standard / Pooled (digest.default)

        result.add(new Sweep(StandardByteDigester.class) {
            void exercise() {
                final StandardByteDigester d = new StandardByteDigester();
                assertTrue(d.matches(binary, d.digest(binary)));
            }
        }.digest("MD5", 1));
        result.add(new Sweep(StandardStringDigester.class) {
            void exercise() {
                final StandardStringDigester d = new StandardStringDigester();
                assertTrue(d.matches(MESSAGE, d.digest(MESSAGE)));
            }
        }.digest("MD5", 1));
        result.add(new Sweep(PooledByteDigester.class) {
            void exercise() {
                final PooledByteDigester d = new PooledByteDigester();
                d.setPoolSize(POOL_SIZE);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertTrue(d.matches(binary, d.digest(binary)));
                }
            }
        }.digest("MD5", POOL_SIZE));
        result.add(new Sweep(PooledStringDigester.class) {
            void exercise() {
                final PooledStringDigester d = new PooledStringDigester();
                d.setPoolSize(POOL_SIZE);
                for (int i = 0; i < POOL_SIZE; i++) {
                    assertTrue(d.matches(MESSAGE, d.digest(MESSAGE)));
                }
            }
        }.digest("MD5", POOL_SIZE));

        // ---- salt / iv random generators (random.salt, random.iv)

        result.add(new Sweep(RandomSaltGenerator.class) {
            void exercise() {
                final RandomSaltGenerator g = new RandomSaltGenerator();
                assertEquals(16, g.generateSalt(16).length);
            }
        }.requires(SR, SHA1PRNG));
        result.add(new Sweep(RandomIvGenerator.class) {
            void exercise() {
                final RandomIvGenerator g = new RandomIvGenerator();
                assertEquals(16, g.generateIv(16).length);
            }
        }.requires(SR, SHA1PRNG));

        // ---- registry

        result.add(new Sweep(AlgorithmRegistry.class) {
            void exercise() {
                assertTrue(AlgorithmRegistry.getAllDigestAlgorithms().contains("MD5"));
                assertTrue(AlgorithmRegistry.getAllPBEAlgorithms().contains("PBEWITHMD5ANDDES"));
            }
        }.requires(ALGORITHMS, "MessageDigest").requires(ALGORITHMS, "Cipher"));

        // ---- intf.service (used by the CLI): StandardStringDigester + StandardPBEStringEncryptor

        result.add(new Sweep(JasyptStatelessService.class) {
            void exercise() throws Exception {
                final JasyptStatelessService service = new JasyptStatelessService();
                final String digest = (String) invokeService(service, "digest", MESSAGE, null);
                final StandardStringDigester checker = new StandardStringDigester();
                checker.setCryptoProvider(new JcaCryptoProvider());
                assertTrue(checker.matches(MESSAGE, digest));
                final String encrypted = (String) invokeService(service, "encrypt", MESSAGE, PASSWORD);
                assertEquals(MESSAGE, invokeService(service, "decrypt", encrypted, PASSWORD));
            }
        }.digest("MD5", 1).pbe(PBE_DEFAULT, false, 1));

        return result;
    }


    /*
     * JasyptStatelessService methods take (input, [password,] ...) followed by
     * value/env-name/sysprop-name triplets: all null means "use the defaults".
     */
    private static Object invokeService(final JasyptStatelessService service, final String name,
            final String input, final String password) throws Exception {
        final Method[] methods = JasyptStatelessService.class.getMethods();
        for (int i = 0; i < methods.length; i++) {
            if (methods[i].getName().equals(name)) {
                final Object[] args = new Object[methods[i].getParameterTypes().length];
                args[0] = input;
                if (password != null) {
                    args[1] = password;
                }
                return methods[i].invoke(service, args);
            }
        }
        throw new AssertionError("No method " + name);
    }


    public void testEveryClassRoutesThroughGlobalCryptoProvider() throws Exception {
        final Iterator<Sweep> iter = sweeps().iterator();
        while (iter.hasNext()) {
            final Sweep sweep = iter.next();
            CryptoPolicy.reset();
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            CryptoProviders.setDefault(recorder);
            try {
                sweep.exercise();
            } finally {
                CryptoProviders.setDefault(null);
            }
            sweep.verify(recorder);
        }
    }


    public void testSweepCoversEveryCryptoConsumer() throws Exception {

        final Set<String> swept = new TreeSet<String>();
        final Iterator<Sweep> iter = sweeps().iterator();
        while (iter.hasNext()) {
            final String name = iter.next().type.getName();
            assertTrue("swept twice: " + name, swept.add(name));
        }

        final Set<String> found = new TreeSet<String>();
        final File root = classesRoot();
        scan(root, new File(root, "org/jasypt"), found);

        // Sanity: the scan works (it must at least find what the sweep covers)
        assertTrue("scan of " + root + " found " + found, found.containsAll(swept));

        final Set<String> exempt = new TreeSet<String>();
        final Iterator<Class<?>> exemptIter = EXEMPT.keySet().iterator();
        while (exemptIter.hasNext()) {
            final String name = exemptIter.next().getName();
            assertFalse("both swept and exempt: " + name, swept.contains(name));
            // Exemptions must not rot: each one is a class the scan finds
            assertTrue("stale exemption (not found by the scan): " + name, found.contains(name));
            exempt.add(name);
        }

        final Set<String> uncovered = new TreeSet<String>(found);
        uncovered.removeAll(swept);
        uncovered.removeAll(exempt);
        assertTrue("crypto consumers neither swept by CryptoProviderSweepTest nor exempted: "
                + uncovered, uncovered.isEmpty());
    }


    private static File classesRoot() throws Exception {
        final URL location = StandardPBEByteEncryptor.class.getProtectionDomain().getCodeSource().getLocation();
        final File root = new File(location.toURI());
        assertTrue("main classes are not a directory: " + root, root.isDirectory());
        return root;
    }


    private static void scan(final File root, final File dir, final Set<String> found) throws Exception {
        final File[] files = dir.listFiles();
        assertNotNull("cannot list " + dir, files);
        for (int i = 0; i < files.length; i++) {
            final File file = files[i];
            if (file.isDirectory()) {
                // The SPI package itself is the choke point, not a consumer
                if (!file.equals(new File(root, "org/jasypt/crypto"))) {
                    scan(root, file, found);
                }
                continue;
            }
            if (!file.getName().endsWith(".class")) {
                continue;
            }
            final String path = file.getAbsolutePath().substring(root.getAbsolutePath().length() + 1);
            final String className =
                path.substring(0, path.length() - ".class".length()).replace(File.separatorChar, '.');
            final Class<?> c = Class.forName(className, false, CryptoProviderSweepTest.class.getClassLoader());
            final int modifiers = c.getModifiers();
            if (!Modifier.isPublic(modifiers) || Modifier.isAbstract(modifiers) || c.isInterface()) {
                continue;
            }
            if (implementsCryptoInterface(c) || referencesCryptoClass(file)) {
                found.add(className);
            }
        }
    }


    private static boolean implementsCryptoInterface(final Class<?> c) {
        for (int i = 0; i < CRYPTO_INTERFACES.length; i++) {
            if (CRYPTO_INTERFACES[i].isAssignableFrom(c)) {
                return true;
            }
        }
        return false;
    }


    private static boolean referencesCryptoClass(final File classFile) throws IOException {
        // Class names appear as UTF-8 (here: ASCII) constants in the class file
        final String content = new String(readFully(classFile), "ISO-8859-1");
        for (int i = 0; i < CRYPTO_REFERENCES.length; i++) {
            if (content.indexOf(CRYPTO_REFERENCES[i]) >= 0) {
                return true;
            }
        }
        return false;
    }


    private static byte[] readFully(final File file) throws IOException {
        final InputStream in = new FileInputStream(file);
        try {
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            final byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

}
