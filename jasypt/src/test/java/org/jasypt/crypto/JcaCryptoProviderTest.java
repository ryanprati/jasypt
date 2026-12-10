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

import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

import junit.framework.TestCase;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.iv.StringFixedIvGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * Parity tests between {@link JcaCryptoProvider} and direct JCA calls (as
 * performed by StandardPBEByteEncryptor, StandardByteDigester,
 * RandomSaltGenerator, RandomIvGenerator and AlgorithmRegistry).
 */
public class JcaCryptoProviderTest extends TestCase {

    // Algorithms used by the existing BouncyCastle*EncryptorTest classes
    private static final String BC_PBE_ALGORITHM = "PBEWITHSHA256AND128BITAES-CBC-BC";
    private static final String UNKNOWN_ALGORITHM = "NoSuchAlgorithmForJasyptTests";
    private static final String UNKNOWN_PROVIDER = "NoSuchProviderForJasyptTests";

    private JcaCryptoProvider cryptoProvider;
    private Provider bcProvider;
    private boolean bcRegisteredByThisTest;


    /**
     * A lookup that can be done directly or through the SPI.
     */
    private interface Lookup {
        Object lookup() throws Exception;
    }


    protected void setUp() throws Exception {
        super.setUp();
        this.cryptoProvider = new JcaCryptoProvider();
        this.bcProvider = new BouncyCastleProvider();
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
            this.bcRegisteredByThisTest = true;
        } else {
            this.bcRegisteredByThisTest = false;
        }
    }


    protected void tearDown() throws Exception {
        if (this.bcRegisteredByThisTest) {
            Security.removeProvider("BC");
        }
        super.tearDown();
    }



    private static Throwable failure(final Lookup lookup) {
        try {
            lookup.lookup();
            return null;
        } catch (Throwable t) {
            return t;
        }
    }


    private static void assertSameFailure(final Lookup direct, final Lookup spi) {
        final Throwable directFailure = failure(direct);
        final Throwable spiFailure = failure(spi);
        assertNotNull("Direct JCA lookup was expected to fail", directFailure);
        assertNotNull("SPI lookup was expected to fail", spiFailure);
        assertEquals(directFailure.getClass(), spiFailure.getClass());
        assertEquals(directFailure.getMessage(), spiFailure.getMessage());
    }


    // ---------------------------------------------------------------------
    // Cipher
    // ---------------------------------------------------------------------

    public void testCipherDefaultProvider() throws Exception {
        final Cipher direct = Cipher.getInstance("PBEWithMD5AndDES");
        final Cipher spi = this.cryptoProvider.getCipher("PBEWithMD5AndDES", ProviderRef.defaultProvider());
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertEquals(direct.getProvider().getName(), spi.getProvider().getName());
        assertEquals(direct.getBlockSize(), spi.getBlockSize());
    }


    public void testCipherNullRefMeansDefault() throws Exception {
        final Cipher direct = Cipher.getInstance("PBEWithMD5AndTripleDES");
        final Cipher spi = this.cryptoProvider.getCipher("PBEWithMD5AndTripleDES", null);
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertEquals(direct.getProvider().getName(), spi.getProvider().getName());
    }


    public void testCipherByProviderObject() throws Exception {
        final Cipher direct = Cipher.getInstance(BC_PBE_ALGORITHM, this.bcProvider);
        final Cipher spi = this.cryptoProvider.getCipher(BC_PBE_ALGORITHM, ProviderRef.of(this.bcProvider));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(this.bcProvider, spi.getProvider());
        assertEquals(direct.getBlockSize(), spi.getBlockSize());
    }


    public void testCipherByProviderName() throws Exception {
        final Cipher direct = Cipher.getInstance(BC_PBE_ALGORITHM, "BC");
        final Cipher spi = this.cryptoProvider.getCipher(BC_PBE_ALGORITHM, ProviderRef.ofName("BC"));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(Security.getProvider("BC"), spi.getProvider());
        assertSame(direct.getProvider(), spi.getProvider());
    }


    public void testCipherFailures() throws Exception {
        final JcaCryptoProvider p = this.cryptoProvider;
        final Provider bc = this.bcProvider;
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance(UNKNOWN_ALGORITHM); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher(UNKNOWN_ALGORITHM, ProviderRef.defaultProvider()); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance(UNKNOWN_ALGORITHM, bc); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher(UNKNOWN_ALGORITHM, ProviderRef.of(bc)); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance(UNKNOWN_ALGORITHM, "BC"); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher(UNKNOWN_ALGORITHM, ProviderRef.ofName("BC")); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance("PBEWithMD5AndDES", UNKNOWN_PROVIDER); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher("PBEWithMD5AndDES", ProviderRef.ofName(UNKNOWN_PROVIDER)); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance("PBEWithMD5AndDES", ""); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher("PBEWithMD5AndDES", ProviderRef.ofName("")); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance("AES/CBC/NoSuchPaddingForJasypt", "SunJCE"); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher("AES/CBC/NoSuchPaddingForJasypt", ProviderRef.ofName("SunJCE")); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return Cipher.getInstance(null); } },
                new Lookup() { public Object lookup() throws Exception { return p.getCipher(null, null); } });
    }


    // ---------------------------------------------------------------------
    // SecretKeyFactory
    // ---------------------------------------------------------------------

    public void testSecretKeyFactoryDefaultProvider() throws Exception {
        final SecretKeyFactory direct = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        final SecretKeyFactory spi = this.cryptoProvider.getSecretKeyFactory("PBEWithMD5AndDES", ProviderRef.defaultProvider());
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertEquals(direct.getProvider().getName(), spi.getProvider().getName());
        final SecretKeyFactory spiNull = this.cryptoProvider.getSecretKeyFactory("PBEWithMD5AndDES", null);
        assertEquals(direct.getProvider().getName(), spiNull.getProvider().getName());
    }


    public void testSecretKeyFactoryByProviderObject() throws Exception {
        final SecretKeyFactory direct = SecretKeyFactory.getInstance(BC_PBE_ALGORITHM, this.bcProvider);
        final SecretKeyFactory spi = this.cryptoProvider.getSecretKeyFactory(BC_PBE_ALGORITHM, ProviderRef.of(this.bcProvider));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(this.bcProvider, spi.getProvider());
    }


    public void testSecretKeyFactoryByProviderName() throws Exception {
        final SecretKeyFactory direct = SecretKeyFactory.getInstance(BC_PBE_ALGORITHM, "BC");
        final SecretKeyFactory spi = this.cryptoProvider.getSecretKeyFactory(BC_PBE_ALGORITHM, ProviderRef.ofName("BC"));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(direct.getProvider(), spi.getProvider());
    }


    public void testSecretKeyFactoryFailures() throws Exception {
        final JcaCryptoProvider p = this.cryptoProvider;
        final Provider bc = this.bcProvider;
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return SecretKeyFactory.getInstance(UNKNOWN_ALGORITHM); } },
                new Lookup() { public Object lookup() throws Exception { return p.getSecretKeyFactory(UNKNOWN_ALGORITHM, null); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return SecretKeyFactory.getInstance(UNKNOWN_ALGORITHM, bc); } },
                new Lookup() { public Object lookup() throws Exception { return p.getSecretKeyFactory(UNKNOWN_ALGORITHM, ProviderRef.of(bc)); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return SecretKeyFactory.getInstance(UNKNOWN_ALGORITHM, "BC"); } },
                new Lookup() { public Object lookup() throws Exception { return p.getSecretKeyFactory(UNKNOWN_ALGORITHM, ProviderRef.ofName("BC")); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return SecretKeyFactory.getInstance("PBEWithMD5AndDES", UNKNOWN_PROVIDER); } },
                new Lookup() { public Object lookup() throws Exception { return p.getSecretKeyFactory("PBEWithMD5AndDES", ProviderRef.ofName(UNKNOWN_PROVIDER)); } });
    }


    // ---------------------------------------------------------------------
    // MessageDigest
    // ---------------------------------------------------------------------

    public void testMessageDigestDefaultProvider() throws Exception {
        final String[] algorithms = {"MD5", "SHA-1", "SHA-256"};
        final byte[] message = "jasypt".getBytes("US-ASCII");
        for (int i = 0; i < algorithms.length; i++) {
            final MessageDigest direct = MessageDigest.getInstance(algorithms[i]);
            final MessageDigest spi = this.cryptoProvider.getMessageDigest(algorithms[i], ProviderRef.defaultProvider());
            assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
            assertEquals(direct.getProvider().getName(), spi.getProvider().getName());
            assertTrue(Arrays.equals(direct.digest(message), spi.digest(message)));
            final MessageDigest spiNull = this.cryptoProvider.getMessageDigest(algorithms[i], null);
            assertEquals(direct.getProvider().getName(), spiNull.getProvider().getName());
        }
    }


    public void testMessageDigestByProviderObject() throws Exception {
        final byte[] message = "jasypt".getBytes("US-ASCII");
        final MessageDigest direct = MessageDigest.getInstance("SHA-256", this.bcProvider);
        final MessageDigest spi = this.cryptoProvider.getMessageDigest("SHA-256", ProviderRef.of(this.bcProvider));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(this.bcProvider, spi.getProvider());
        assertTrue(Arrays.equals(direct.digest(message), spi.digest(message)));
    }


    public void testMessageDigestByProviderName() throws Exception {
        final byte[] message = "jasypt".getBytes("US-ASCII");
        final MessageDigest direct = MessageDigest.getInstance("SHA-256", "BC");
        final MessageDigest spi = this.cryptoProvider.getMessageDigest("SHA-256", ProviderRef.ofName("BC"));
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertSame(direct.getProvider(), spi.getProvider());
        assertTrue(Arrays.equals(direct.digest(message), spi.digest(message)));
    }


    public void testMessageDigestFailures() throws Exception {
        final JcaCryptoProvider p = this.cryptoProvider;
        final Provider bc = this.bcProvider;
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return MessageDigest.getInstance(UNKNOWN_ALGORITHM); } },
                new Lookup() { public Object lookup() throws Exception { return p.getMessageDigest(UNKNOWN_ALGORITHM, null); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return MessageDigest.getInstance(UNKNOWN_ALGORITHM, bc); } },
                new Lookup() { public Object lookup() throws Exception { return p.getMessageDigest(UNKNOWN_ALGORITHM, ProviderRef.of(bc)); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return MessageDigest.getInstance(UNKNOWN_ALGORITHM, "BC"); } },
                new Lookup() { public Object lookup() throws Exception { return p.getMessageDigest(UNKNOWN_ALGORITHM, ProviderRef.ofName("BC")); } });
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return MessageDigest.getInstance("MD5", UNKNOWN_PROVIDER); } },
                new Lookup() { public Object lookup() throws Exception { return p.getMessageDigest("MD5", ProviderRef.ofName(UNKNOWN_PROVIDER)); } });
    }


    // ---------------------------------------------------------------------
    // SecureRandom
    // ---------------------------------------------------------------------

    public void testSecureRandomSha1Prng() throws Exception {
        final SecureRandom direct = SecureRandom.getInstance("SHA1PRNG");
        final SecureRandom spi = this.cryptoProvider.getSecureRandom("SHA1PRNG");
        assertEquals("SHA1PRNG", spi.getAlgorithm());
        assertEquals(direct.getAlgorithm(), spi.getAlgorithm());
        assertEquals(direct.getProvider().getName(), spi.getProvider().getName());

        // Same seed -> same output proves the same SHA1PRNG implementation
        final byte[] seed = "jasypt-seed".getBytes("US-ASCII");
        direct.setSeed(seed);
        spi.setSeed(seed);
        final byte[] directBytes = new byte[32];
        final byte[] spiBytes = new byte[32];
        direct.nextBytes(directBytes);
        spi.nextBytes(spiBytes);
        assertTrue(Arrays.equals(directBytes, spiBytes));
    }


    public void testSecureRandomNoFallback() throws Exception {
        final JcaCryptoProvider p = this.cryptoProvider;
        assertSameFailure(
                new Lookup() { public Object lookup() throws Exception { return SecureRandom.getInstance(UNKNOWN_ALGORITHM); } },
                new Lookup() { public Object lookup() throws Exception { return p.getSecureRandom(UNKNOWN_ALGORITHM); } });
    }


    // ---------------------------------------------------------------------
    // PBE parameter spec
    // ---------------------------------------------------------------------

    /*
     * PBEParameterSpec.getParameterSpec() only exists since Java 8, so it is
     * called reflectively to keep this test compilable against Java 6 APIs.
     */
    private static AlgorithmParameterSpec getNestedParameterSpec(final PBEParameterSpec spec) throws Exception {
        final Method method;
        try {
            method = PBEParameterSpec.class.getMethod("getParameterSpec", new Class[0]);
        } catch (NoSuchMethodException e) {
            return null;
        }
        return (AlgorithmParameterSpec) method.invoke(spec, new Object[0]);
    }


    private static boolean java8PBEParameterSpecAvailable() {
        try {
            PBEParameterSpec.class.getConstructor(
                    new Class[] {byte[].class, int.class, AlgorithmParameterSpec.class});
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }


    public void testPBEParameterSpecWithoutIv() throws Exception {
        final byte[] salt = "12345678".getBytes("US-ASCII");
        final AlgorithmParameterSpec spec = this.cryptoProvider.createPBEParameterSpec(salt, 1000, null);
        assertTrue(spec instanceof PBEParameterSpec);
        final PBEParameterSpec pbeSpec = (PBEParameterSpec) spec;
        assertTrue(Arrays.equals(salt, pbeSpec.getSalt()));
        assertEquals(1000, pbeSpec.getIterationCount());
        assertNull(getNestedParameterSpec(pbeSpec));
    }


    public void testPBEParameterSpecWithIv() throws Exception {
        final byte[] salt = "1234567890123456".getBytes("US-ASCII");
        final byte[] iv = "abcdefghijklmnop".getBytes("US-ASCII");
        final AlgorithmParameterSpec spec = this.cryptoProvider.createPBEParameterSpec(salt, 1234, iv);
        assertTrue(spec instanceof PBEParameterSpec);
        final PBEParameterSpec pbeSpec = (PBEParameterSpec) spec;
        assertTrue(Arrays.equals(salt, pbeSpec.getSalt()));
        assertEquals(1234, pbeSpec.getIterationCount());
        if (java8PBEParameterSpecAvailable()) {
            final AlgorithmParameterSpec nested = getNestedParameterSpec(pbeSpec);
            assertTrue(nested instanceof IvParameterSpec);
            assertTrue(Arrays.equals(iv, ((IvParameterSpec) nested).getIV()));
        }
    }


    public void testPBEParameterSpecWithEmptyIv() throws Exception {
        // NoIvGenerator produces byte[0]: IvParameterSpec accepts it, so
        // (as in StandardPBEByteEncryptor) an empty IV is carried.
        final byte[] salt = "12345678".getBytes("US-ASCII");
        final AlgorithmParameterSpec spec = this.cryptoProvider.createPBEParameterSpec(salt, 1000, new byte[0]);
        assertTrue(spec instanceof PBEParameterSpec);
        if (java8PBEParameterSpecAvailable()) {
            final AlgorithmParameterSpec nested = getNestedParameterSpec((PBEParameterSpec) spec);
            assertTrue(nested instanceof IvParameterSpec);
            assertEquals(0, ((IvParameterSpec) nested).getIV().length);
        }
    }


    public void testPBEParameterSpecIvIsUsedLikeStandardPBEByteEncryptor() throws Exception {

        final String algorithm = "PBEWithHMACSHA512AndAES_256";
        final String password = "jasyptPassword";
        final String saltString = "0123456789ABCDEF"; // 16 bytes = AES block size
        final String ivString = "FEDCBA9876543210";   // 16 bytes = AES block size
        final byte[] message = "Some message to be encrypted".getBytes("UTF-8");

        // Existing path: fixed salt and fixed IV, neither included in the output
        final StandardPBEByteEncryptor encryptor = new StandardPBEByteEncryptor();
        encryptor.setAlgorithm(algorithm);
        encryptor.setPassword(password);
        encryptor.setSaltGenerator(new StringFixedSaltGenerator(saltString, "US-ASCII"));
        encryptor.setIvGenerator(new StringFixedIvGenerator(ivString, "US-ASCII"));
        final byte[] expected = encryptor.encrypt(message);

        // SPI path
        final SecretKeyFactory factory =
            this.cryptoProvider.getSecretKeyFactory(algorithm, ProviderRef.defaultProvider());
        final SecretKey key = factory.generateSecret(new PBEKeySpec(password.toCharArray()));
        final Cipher cipher = this.cryptoProvider.getCipher(algorithm, ProviderRef.defaultProvider());
        final AlgorithmParameterSpec spec =
            this.cryptoProvider.createPBEParameterSpec(
                    saltString.getBytes("US-ASCII"),
                    StandardPBEByteEncryptor.DEFAULT_KEY_OBTENTION_ITERATIONS,
                    ivString.getBytes("US-ASCII"));
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        final byte[] actual = cipher.doFinal(message);

        assertTrue(Arrays.equals(expected, actual));

        // And it decrypts with the existing path
        assertTrue(Arrays.equals(message, encryptor.decrypt(actual)));

        // Without the IV the result is different (proves the IV is carried)
        final Cipher cipherNoIv = this.cryptoProvider.getCipher(algorithm, null);
        cipherNoIv.init(Cipher.ENCRYPT_MODE, key,
                this.cryptoProvider.createPBEParameterSpec(
                        saltString.getBytes("US-ASCII"),
                        StandardPBEByteEncryptor.DEFAULT_KEY_OBTENTION_ITERATIONS,
                        null));
        assertFalse(Arrays.equals(expected, cipherNoIv.doFinal(message)));

    }


    // ---------------------------------------------------------------------
    // Algorithm enumeration
    // ---------------------------------------------------------------------

    public void testGetAlgorithms() throws Exception {
        final String[] types = {"Cipher", "MessageDigest", "SecretKeyFactory", "SecureRandom", "cipher", "NoSuchServiceType"};
        for (int i = 0; i < types.length; i++) {
            final Set<String> direct = Security.getAlgorithms(types[i]);
            final Set<String> spi = this.cryptoProvider.getAlgorithms(types[i]);
            assertEquals(direct, spi);
        }
        assertTrue(this.cryptoProvider.getAlgorithms("MessageDigest").contains("MD5"));
        assertTrue(this.cryptoProvider.getAlgorithms("Cipher").contains("PBEWITHMD5ANDDES"));
    }

}
