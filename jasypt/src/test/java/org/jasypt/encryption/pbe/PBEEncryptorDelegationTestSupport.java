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
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.PBEConfig;
import org.jasypt.exceptions.AlreadyInitializedException;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.text.TextEncryptor;


/**
 * Shared fixture for the tests of the <tt>setCryptoProvider</tt> /
 * <tt>setProfile</tt> methods that the String, BigInteger, BigDecimal and
 * Pooled PBE encryptors delegate to {@link StandardPBEByteEncryptor}, and for
 * the crypto provider routing tests of every PBE encryptor (Standard, Pooled
 * and util). Global crypto state is reset before and after every test, and
 * system properties changed with {@link #setSystemProperty(String, String)}
 * are restored.
 */
public abstract class PBEEncryptorDelegationTestSupport extends TestCase {

    protected static final String PASSWORD = "A password";

    protected static final String STRONG_ALGORITHM = "PBEWithMD5AndTripleDES";

    /** PBKDF2-HMAC-SHA512 + AES-256-CBC: 16-byte salt and (random) IV. */
    protected static final String AES_ALGORITHM = "PBEWithHMACSHA512AndAES_256";


    protected static final int POOL_SIZE = 4;

    // Message types (index into standards() / pooled())
    protected static final int BYTE = 0;
    protected static final int STRING = 1;
    protected static final int BIG_INTEGER = 2;
    protected static final int BIG_DECIMAL = 3;

    private final Map<String,String> savedSystemProperties = new HashMap<String,String>();


    /**
     * Uniform encrypt/decrypt view over any PBE encryptor (including the
     * util encryptors, which have no configuration methods).
     */
    protected static abstract class Subject {

        private final String name;

        protected Subject(final String name) {
            super();
            this.name = name;
        }

        public String toString() {
            return this.name;
        }

        abstract Object message();
        abstract Object encrypt(Object message);
        abstract Object decrypt(Object encrypted);

        boolean sameMessage(final Object a, final Object b) {
            if (a instanceof byte[]) {
                return Arrays.equals((byte[]) a, (byte[]) b);
            }
            return a.equals(b);
        }

    }


    /**
     * Uniform view over the configurable (Standard and Pooled) encryptor
     * types under test.
     */
    protected static abstract class Target extends Subject {

        protected Target(final String name) {
            super(name);
        }

        abstract void setPassword(String password);
        abstract void setAlgorithm(String algorithm);
        abstract void setKeyObtentionIterations(int iterations);
        abstract void setConfig(PBEConfig config);
        abstract void setCryptoProvider(CryptoProvider cryptoProvider);
        abstract void setProfile(String profileName);
        abstract void initialize();

    }


    protected void setUp() throws Exception {
        super.setUp();
        CryptoProviders.reset();
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        final Iterator<Map.Entry<String,String>> iter =
            this.savedSystemProperties.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<String,String> entry = iter.next();
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        this.savedSystemProperties.clear();
        CryptoProviders.reset();
        CryptoPolicy.reset();
        super.tearDown();
    }


    /**
     * Sets (or, if value is null, clears) a system property; its original
     * value is restored in tearDown.
     */
    protected void setSystemProperty(final String name, final String value) {
        if (!this.savedSystemProperties.containsKey(name)) {
            this.savedSystemProperties.put(name, System.getProperty(name));
        }
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
    }


    /**
     * Configures a PBE profile through system properties (restored in
     * tearDown): algorithm, ivGenerator and legacy keys; a null value
     * clears the key.
     */
    protected void setPBEProfileProperties(final String profileName, final String algorithm,
            final String ivGenerator, final String legacy) {
        setSystemProperty(CryptoPolicy.toSystemPropertyName(profileName, CryptoPolicy.KEY_ALGORITHM),
                algorithm);
        setSystemProperty(CryptoPolicy.toSystemPropertyName(profileName, CryptoPolicy.KEY_IV_GENERATOR),
                ivGenerator);
        setSystemProperty(CryptoPolicy.toSystemPropertyName(profileName, CryptoPolicy.KEY_LEGACY),
                legacy);
    }


    protected static Target standardByte() {
        final StandardPBEByteEncryptor e = new StandardPBEByteEncryptor();
        return new Target("StandardPBEByteEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A byte message".getBytes(); }
            Object encrypt(final Object m) { return e.encrypt((byte[]) m); }
            Object decrypt(final Object m) { return e.decrypt((byte[]) m); }
        };
    }


    protected static Target standardString() {
        final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        return new Target("StandardPBEStringEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A string message"; }
            Object encrypt(final Object m) { return e.encrypt((String) m); }
            Object decrypt(final Object m) { return e.decrypt((String) m); }
        };
    }


    protected static Target standardBigInteger() {
        final StandardPBEBigIntegerEncryptor e = new StandardPBEBigIntegerEncryptor();
        return new Target("StandardPBEBigIntegerEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigInteger("-12345678901234567890"); }
            Object encrypt(final Object m) { return e.encrypt((BigInteger) m); }
            Object decrypt(final Object m) { return e.decrypt((BigInteger) m); }
        };
    }


    protected static Target standardBigDecimal() {
        final StandardPBEBigDecimalEncryptor e = new StandardPBEBigDecimalEncryptor();
        return new Target("StandardPBEBigDecimalEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigDecimal("-1234567890.0987654321"); }
            Object encrypt(final Object m) { return e.encrypt((BigDecimal) m); }
            Object decrypt(final Object m) { return e.decrypt((BigDecimal) m); }
        };
    }


    protected static Target pooledByte() {
        final PooledPBEByteEncryptor e = new PooledPBEByteEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEByteEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A byte message".getBytes(); }
            Object encrypt(final Object m) { return e.encrypt((byte[]) m); }
            Object decrypt(final Object m) { return e.decrypt((byte[]) m); }
        };
    }


    protected static Target pooledString() {
        final PooledPBEStringEncryptor e = new PooledPBEStringEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEStringEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return "A string message"; }
            Object encrypt(final Object m) { return e.encrypt((String) m); }
            Object decrypt(final Object m) { return e.decrypt((String) m); }
        };
    }


    protected static Target pooledBigInteger() {
        final PooledPBEBigIntegerEncryptor e = new PooledPBEBigIntegerEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEBigIntegerEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigInteger("-12345678901234567890"); }
            Object encrypt(final Object m) { return e.encrypt((BigInteger) m); }
            Object decrypt(final Object m) { return e.decrypt((BigInteger) m); }
        };
    }


    protected static Target pooledBigDecimal() {
        final PooledPBEBigDecimalEncryptor e = new PooledPBEBigDecimalEncryptor();
        e.setPoolSize(POOL_SIZE);
        return new Target("PooledPBEBigDecimalEncryptor") {
            void setPassword(final String p) { e.setPassword(p); }
            void setAlgorithm(final String a) { e.setAlgorithm(a); }
            void setKeyObtentionIterations(final int i) { e.setKeyObtentionIterations(i); }
            void setConfig(final PBEConfig c) { e.setConfig(c); }
            void setCryptoProvider(final CryptoProvider c) { e.setCryptoProvider(c); }
            void setProfile(final String p) { e.setProfile(p); }
            void initialize() { e.initialize(); }
            Object message() { return new BigDecimal("-1234567890.0987654321"); }
            Object encrypt(final Object m) { return e.encrypt((BigDecimal) m); }
            Object decrypt(final Object m) { return e.decrypt((BigDecimal) m); }
        };
    }


    protected static Target[] standards() {
        return new Target[] {
                standardByte(), standardString(), standardBigInteger(), standardBigDecimal()
        };
    }


    protected static Target[] pooled() {
        return new Target[] {
                pooledByte(), pooledString(), pooledBigInteger(), pooledBigDecimal()
        };
    }


    /**
     * @param cls the simple name of a util text / binary / numeric
     *        encryptor (for example <tt>AES256TextEncryptor</tt>).
     * @return a new instance with password {@link #PASSWORD}.
     */
    protected static Subject util(final String cls) {
        return util(cls, PASSWORD);
    }


    /**
     * @param cls the simple name of a util text / binary / numeric
     *        encryptor (for example <tt>AES256TextEncryptor</tt>).
     * @param password the password (for example a golden vector's).
     * @return a new instance with the given password.
     */
    protected static Subject util(final String cls, final String password) {
        if (cls.endsWith("BinaryEncryptor")) {
            final BinaryEncryptor e = GoldenVectorFactory.binaryEncryptor(cls, password);
            return new Subject(cls) {
                Object message() { return "A byte message".getBytes(); }
                Object encrypt(final Object m) { return e.encrypt((byte[]) m); }
                Object decrypt(final Object m) { return e.decrypt((byte[]) m); }
            };
        }
        if (cls.endsWith("TextEncryptor")) {
            final TextEncryptor e = GoldenVectorFactory.textEncryptor(cls, password);
            return new Subject(cls) {
                Object message() { return "A string message"; }
                Object encrypt(final Object m) { return e.encrypt((String) m); }
                Object decrypt(final Object m) { return e.decrypt((String) m); }
            };
        }
        if (cls.endsWith("IntegerNumberEncryptor")) {
            final IntegerNumberEncryptor e = GoldenVectorFactory.integerEncryptor(cls, password);
            return new Subject(cls) {
                Object message() { return new BigInteger("-12345678901234567890"); }
                Object encrypt(final Object m) { return e.encrypt((BigInteger) m); }
                Object decrypt(final Object m) { return e.decrypt((BigInteger) m); }
            };
        }
        final DecimalNumberEncryptor e = GoldenVectorFactory.decimalEncryptor(cls, password);
        return new Subject(cls) {
            Object message() { return new BigDecimal("-1234567890.0987654321"); }
            Object encrypt(final Object m) { return e.encrypt((BigDecimal) m); }
            Object decrypt(final Object m) { return e.decrypt((BigDecimal) m); }
        };
    }


    /**
     * @param prefix <tt>Basic</tt>, <tt>Strong</tt> or <tt>AES256</tt>.
     * @param messageType BYTE, STRING, BIG_INTEGER or BIG_DECIMAL.
     * @return the simple name of the util encryptor.
     */
    protected static String utilClassName(final String prefix, final int messageType) {
        final String[] suffixes = {
                "BinaryEncryptor", "TextEncryptor", "IntegerNumberEncryptor", "DecimalNumberEncryptor"
        };
        return prefix + suffixes[messageType];
    }


    /**
     * Encrypts and decrypts with the subject, checks the round trip and
     * returns the encrypted message.
     */
    protected static Object assertRoundTrip(final Subject target) {
        final Object message = target.message();
        final Object encrypted = target.encrypt(message);
        assertTrue(target.toString(), target.sameMessage(message, target.decrypt(encrypted)));
        return encrypted;
    }


    /**
     * @return true if decryption succeeds and gives the expected message;
     *         false if it fails or gives a different value (wrong key that
     *         happened to pass the padding check).
     */
    protected static boolean decrypts(final Subject target, final Object encrypted,
            final Object expected) {
        try {
            return target.sameMessage(expected, target.decrypt(encrypted));
        } catch (final RuntimeException e) {
            return false;
        }
    }


    protected static void assertAllCallsUseAlgorithm(final RecordingCryptoProvider recorder,
            final String method, final String algorithm) {
        final List<RecordingCryptoProvider.Call> calls = recorder.getCalls(method);
        assertFalse(method, calls.isEmpty());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(call.toString(), algorithm, call.getAlgorithm());
        }
    }


    protected static void assertAlreadyInitialized(final Target target) {
        try {
            target.setCryptoProvider(new RecordingCryptoProvider());
            fail(target + ": setCryptoProvider after initialization");
        } catch (final AlreadyInitializedException expected) {
            // expected
        }
        try {
            target.setCryptoProvider(null);
            fail(target + ": setCryptoProvider(null) after initialization");
        } catch (final AlreadyInitializedException expected) {
            // expected
        }
        try {
            target.setProfile(CryptoPolicy.PROFILE_PBE_STRONG);
            fail(target + ": setProfile after initialization");
        } catch (final AlreadyInitializedException expected) {
            // expected
        }
    }

}
