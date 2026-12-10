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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.jasypt.crypto.AlgorithmProfile;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.SimpleStringPBEConfig;
import org.jasypt.golden.GoldenVectorIO;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;


/**
 * Legacy decryption fallback (profile <tt>legacy</tt> key) against the
 * golden ciphertexts produced by the unmodified code with
 * <tt>PBEWithMD5AndDES</tt>, the built-in <tt>pbe.default</tt> algorithm:
 * <ul>
 *   <li><tt>pbe.default</tt> rotated by system property to
 *       <tt>PBEWithMD5AndTripleDES</tt> with legacy
 *       <tt>PBEWithMD5AndDES</tt> still decrypts them, with Standard and
 *       Pooled encryptors of every message type, and encrypts with
 *       TripleDES;</li>
 *   <li>with an empty legacy list, decryption failures are exactly the
 *       same as those of an encryptor created without any system
 *       property.</li>
 * </ul>
 * The encryptors under test never set an algorithm or iteration count, so
 * those come from the <tt>pbe.default</tt> profile. Golden ciphertexts are
 * fixed bytes, so every decryption here is deterministic.
 */
public class PBELegacyFallbackGoldenVectorTest extends PBEEncryptorDelegationTestSupport {

    private static final String LEGACY_ALGORITHM = "PBEWithMD5AndDES";

    private static final String SYSPROP_ALGORITHM =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_ALGORITHM);
    private static final String SYSPROP_LEGACY =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_LEGACY);
    private static final String SYSPROP_ITERATIONS =
        CryptoPolicy.toSystemPropertyName(CryptoPolicy.PROFILE_PBE_DEFAULT, CryptoPolicy.KEY_ITERATIONS);


    /**
     * A golden ciphertext, its plaintext, and the configuration (other
     * than algorithm and iterations) needed to decrypt it.
     */
    private static final class Vector {

        final String id;
        final int type;
        final String password;
        final String wrongPassword;
        /** Hidden fixed salt, or null if the salt is in the ciphertext. */
        final String hiddenSalt;
        final String outputType;
        final Object plaintext;
        final Object ciphertext;

        Vector(final Map<String, String> r, final String kind) {
            this.id = r.get("id");
            this.password = GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "passwordB64"));
            this.wrongPassword = (r.containsKey("wrongPasswordB64") ?
                    GoldenVectorIO.textFromB64(r.get("wrongPasswordB64")) : null);
            this.hiddenSalt = ("hidden".equals(r.get("fixedMode")) ?
                    GoldenVectorIO.textFromB64(r.get("saltB64")) : null);
            this.outputType = r.get("outputType");
            if ("byte".equals(kind) || "binary".equals(kind)) {
                this.type = BYTE;
                this.plaintext = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "plaintextB64"));
                this.ciphertext = GoldenVectorIO.unb64(GoldenVectorIO.get(r, "ciphertextB64"));
            } else if ("string".equals(kind) || "text".equals(kind)
                    || "pbe-string-default".equals(kind)) {
                this.type = STRING;
                this.plaintext = GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "plaintextB64"));
                this.ciphertext = GoldenVectorIO.get(r, "ciphertext");
            } else if ("biginteger".equals(kind) || "integer".equals(kind)) {
                this.type = BIG_INTEGER;
                this.plaintext = new BigInteger(GoldenVectorIO.get(r, "plaintext"));
                this.ciphertext = new BigInteger(GoldenVectorIO.get(r, "ciphertext"));
            } else if ("bigdecimal".equals(kind) || "decimal".equals(kind)) {
                this.type = BIG_DECIMAL;
                this.plaintext = new BigDecimal(GoldenVectorIO.get(r, "plaintext"));
                this.ciphertext = new BigDecimal(GoldenVectorIO.get(r, "ciphertext"));
            } else {
                throw new IllegalArgumentException(kind);
            }
        }

        /**
         * Configures the target for this vector with the password (or the
         * wrong one), without algorithm or iterations, and an explicit
         * algorithm if not null.
         */
        Target configure(final Target target, final boolean wrong, final String algorithm) {
            final SimpleStringPBEConfig config = new SimpleStringPBEConfig();
            config.setPassword(wrong ? this.wrongPassword : this.password);
            if (this.hiddenSalt != null) {
                config.setSaltGenerator(new StringFixedSaltGenerator(this.hiddenSalt));
            }
            if (this.outputType != null) {
                config.setStringOutputType(this.outputType);
            }
            if (algorithm != null) {
                config.setAlgorithm(algorithm);
            }
            target.setConfig(config);
            return target;
        }

        public String toString() {
            return this.id;
        }

    }


    /**
     * All golden PBEWithMD5AndDES ciphertexts with 1000 iterations, the
     * default JCE provider and no IV: the deterministic pbe.tsv vectors
     * (4 message types, hidden and included salt, base64 and hexadecimal
     * strings) and the random-salt util-random.tsv vectors of the Basic*
     * util encryptors and of the default StandardPBEStringEncryptor.
     */
    private static List<Vector> legacyVectors() throws Exception {
        final List<Vector> result = new ArrayList<Vector>();
        final Iterator<Map<String, String>> pbe = GoldenVectorIO.load("/golden/pbe.tsv").iterator();
        while (pbe.hasNext()) {
            final Map<String, String> r = pbe.next();
            if (LEGACY_ALGORITHM.equals(r.get("algorithm")) && "default".equals(r.get("provider"))
                    && "1000".equals(r.get("iterations")) && "none".equals(r.get("ivB64"))) {
                result.add(new Vector(r, r.get("encryptor")));
            }
        }
        final Iterator<Map<String, String>> util =
            GoldenVectorIO.load("/golden/util-random.tsv").iterator();
        while (util.hasNext()) {
            final Map<String, String> r = util.next();
            final String cls = r.get("class");
            if (cls.startsWith("Basic") && !"password".equals(r.get("kind"))
                    || "pbe-string-default".equals(r.get("kind"))) {
                result.add(new Vector(r, r.get("kind")));
            }
        }
        // pbe.tsv: 2 fixed modes x (5 byte + 4 base64 + 4 hex + 5 BigInteger
        // + 6 BigDecimal); util-random.tsv: 4 + 5 + 5 + 6 Basic* + 4 default
        assertEquals(48 + 24, result.size());
        return result;
    }


    protected void setUp() throws Exception {
        super.setUp();
        setSystemProperty(SYSPROP_ALGORITHM, null);
        setSystemProperty(SYSPROP_LEGACY, null);
        setSystemProperty(SYSPROP_ITERATIONS, null);
        setSystemProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, null);
    }


    private void rotate() {
        setSystemProperty(SYSPROP_ALGORITHM, STRONG_ALGORITHM);
        setSystemProperty(SYSPROP_LEGACY, LEGACY_ALGORITHM);
    }


    private static Target newTarget(final boolean pooled, final int type) {
        return pooled ? pooled()[type] : standards()[type];
    }


    /*
     * (a) + (c) Standard and Pooled encryptors of every type decrypt the
     * old golden ciphertexts after the rotation.
     */
    private void checkRotatedDecryption(final boolean pooled) throws Exception {
        rotate();
        final Iterator<Vector> iter = legacyVectors().iterator();
        while (iter.hasNext()) {
            final Vector v = iter.next();
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            final Target rotated = v.configure(newTarget(pooled, v.type), false, null);
            rotated.setCryptoProvider(recorder);
            // Pooled: every member falls back
            final int decryptions = (pooled ? POOL_SIZE : 1);
            for (int i = 0; i < decryptions; i++) {
                assertTrue(v.id, rotated.sameMessage(v.plaintext, rotated.decrypt(v.ciphertext)));
            }
            // Primary on TripleDES, fallback on DES
            final List<RecordingCryptoProvider.Call> ciphers =
                recorder.getCalls(RecordingCryptoProvider.GET_CIPHER);
            assertEquals(v.id, 4 * decryptions, ciphers.size());
            assertEquals(v.id, STRONG_ALGORITHM, ciphers.get(0).getAlgorithm());
            assertEquals(v.id, LEGACY_ALGORITHM, ciphers.get(ciphers.size() - 1).getAlgorithm());
        }
    }


    public void testRotatedStandardEncryptorsDecryptGoldenCiphertexts() throws Exception {
        checkRotatedDecryption(false);
    }


    public void testRotatedPooledEncryptorsDecryptGoldenCiphertexts() throws Exception {
        checkRotatedDecryption(true);
    }


    /*
     * The golden ciphertexts are not decryptable under the rotation without
     * the legacy list (proving that the fallback is what decrypts them).
     */
    public void testRotationWithoutLegacyListDoesNotDecryptGoldenCiphertexts() throws Exception {
        setSystemProperty(SYSPROP_ALGORITHM, STRONG_ALGORITHM);
        final Iterator<Vector> iter = legacyVectors().iterator();
        while (iter.hasNext()) {
            final Vector v = iter.next();
            final Target rotated = v.configure(newTarget(false, v.type), false, null);
            assertFalse(v.id, decrypts(rotated, v.ciphertext, v.plaintext));
        }
    }


    /*
     * (a) After the rotation, encrypt() uses TripleDES: with a fixed salt
     * (deterministic), the output differs from the golden ciphertext, an
     * explicit TripleDES encryptor decrypts it and an explicit DES one does
     * not.
     */
    public void testRotatedEncryptionUsesTripleDes() throws Exception {
        final Iterator<Vector> iter = legacyVectors().iterator();
        int checked = 0;
        while (iter.hasNext()) {
            final Vector v = iter.next();
            if (v.hiddenSalt == null) {
                continue;
            }
            rotate();
            final Target rotated = v.configure(newTarget(false, v.type), false, null);
            final Object encrypted = rotated.encrypt(v.plaintext);
            setSystemProperty(SYSPROP_ALGORITHM, null);
            setSystemProperty(SYSPROP_LEGACY, null);

            assertFalse(v.id, rotated.sameMessage(v.ciphertext, encrypted));
            final Target tripleDes = v.configure(newTarget(false, v.type), false, STRONG_ALGORITHM);
            assertTrue(v.id, tripleDes.sameMessage(v.plaintext, tripleDes.decrypt(encrypted)));
            final Target des = v.configure(newTarget(false, v.type), false, LEGACY_ALGORITHM);
            assertFalse(v.id, decrypts(des, encrypted, v.plaintext));
            // ... while DES (the golden configuration) still decrypts the golden one
            assertTrue(v.id, des.sameMessage(v.plaintext, des.decrypt(v.ciphertext)));
            checked++;
        }
        assertEquals(24, checked);
    }


    /**
     * The observable outcome of a decryption: the exception class, message
     * and cause class, or the decrypted value.
     */
    private static String outcome(final Target target, final Object input) {
        try {
            final Object result = target.decrypt(input);
            return "result: " + (result instanceof byte[] ?
                    GoldenVectorIO.b64((byte[]) result) : String.valueOf(result));
        } catch (final RuntimeException e) {
            return e.getClass().getName() + ": " + e.getMessage() + " / cause: "
                + (e.getCause() == null ? null : e.getCause().getClass().getName());
        }
    }


    /** Inputs that the given type of encryptor cannot decrypt. */
    private static Object[] undecryptable(final int type) {
        switch (type) {
            case BYTE:
                return new Object[] { new byte[] { 1, 2, 3 }, new byte[13], new byte[24] };
            case STRING:
                return new Object[] { "AAAA", "not base64 !!", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
            case BIG_INTEGER:
                return new Object[] { BigInteger.valueOf(5), new BigInteger(1, new byte[13]) };
            default:
                return new Object[] { BigDecimal.valueOf(5), new BigDecimal("-1.5") };
        }
    }


    /*
     * (b) With an empty legacy list (not set, empty or blank), failures are
     * exactly those of a fresh encryptor created without any system
     * property: undecryptable input and golden ciphertexts decrypted with a
     * wrong password, with the default and with a rotated algorithm.
     */
    public void testEmptyLegacyListFailsExactlyAsBefore() throws Exception {
        final String[] emptyLegacyValues = { null, "", " , " };
        final String[] algorithms = { null, STRONG_ALGORITHM };
        final List<Vector> vectors = legacyVectors();
        for (int a = 0; a < algorithms.length; a++) {
            for (int type = BYTE; type <= BIG_DECIMAL; type++) {

                final List<Object> inputs = new ArrayList<Object>(Arrays.asList(undecryptable(type)));
                final List<Vector> wrongPassword = new ArrayList<Vector>();
                final Iterator<Vector> iter = vectors.iterator();
                while (iter.hasNext()) {
                    final Vector v = iter.next();
                    if (v.type == type && v.wrongPassword != null) {
                        wrongPassword.add(v);
                    }
                }
                assertFalse(wrongPassword.isEmpty());

                // Reference outcomes: no system property at all; the rotated
                // algorithm is set explicitly instead.
                setSystemProperty(SYSPROP_ALGORITHM, null);
                setSystemProperty(SYSPROP_LEGACY, null);
                final List<String> expected = new ArrayList<String>();
                final Target reference = standards()[type];
                reference.setPassword(PASSWORD);
                if (algorithms[a] != null) {
                    reference.setAlgorithm(algorithms[a]);
                }
                for (int i = 0; i < inputs.size(); i++) {
                    expected.add(outcome(reference, inputs.get(i)));
                    assertTrue(expected.get(i), expected.get(i).startsWith(
                            "org.jasypt.exceptions.EncryptionOperationNotPossibleException: null / cause: null"));
                }
                for (int i = 0; i < wrongPassword.size(); i++) {
                    final Vector v = wrongPassword.get(i);
                    expected.add(outcome(
                            v.configure(newTarget(false, type), true, algorithms[a]), v.ciphertext));
                }

                for (int e = 0; e < emptyLegacyValues.length; e++) {
                    setSystemProperty(SYSPROP_ALGORITHM, algorithms[a]);
                    setSystemProperty(SYSPROP_LEGACY, emptyLegacyValues[e]);
                    final String label = "type " + type + ", algorithm " + algorithms[a]
                        + ", legacy [" + emptyLegacyValues[e] + "]";
                    final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
                    final Target target = standards()[type];
                    target.setPassword(PASSWORD);
                    target.setCryptoProvider(recorder);
                    for (int i = 0; i < inputs.size(); i++) {
                        assertEquals(label, expected.get(i), outcome(target, inputs.get(i)));
                    }
                    // No secondary configuration
                    assertEquals(label, 2, recorder.countCalls(RecordingCryptoProvider.GET_CIPHER));
                    for (int i = 0; i < wrongPassword.size(); i++) {
                        final Vector v = wrongPassword.get(i);
                        assertEquals(label + " " + v.id, expected.get(inputs.size() + i),
                                outcome(v.configure(newTarget(false, type), true, null), v.ciphertext));
                    }
                }
            }
        }
    }


    // ---------------------------------------------------------------------
    // Rotation across IV layouts: to PBEWithHMACSHA512AndAES_256 with a
    // random IV, with the legacy entry "PBEWithMD5AndDES::none"
    // ---------------------------------------------------------------------

    private static final String LEGACY_NO_IV = LEGACY_ALGORITHM + "::none";


    /**
     * The golden PBEWithMD5AndDES ciphertexts whose salt is in the
     * ciphertext (random salt, or fixed salt included in the output): the
     * included-salt pbe.tsv vectors and the random-salt util-random.tsv
     * vectors of the Basic* util encryptors and of the default
     * StandardPBEStringEncryptor.
     */
    private static List<Vector> includedSaltLegacyVectors() throws Exception {
        final List<Vector> result = new ArrayList<Vector>();
        final Iterator<Vector> iter = legacyVectors().iterator();
        while (iter.hasNext()) {
            final Vector v = iter.next();
            if (v.hiddenSalt == null) {
                result.add(v);
            }
        }
        // pbe.tsv: 24 included-salt; util-random.tsv: 20 Basic* + 4 default
        assertEquals(24 + 24, result.size());
        return result;
    }


    /**
     * The util-random.tsv vectors of the util text / binary / numeric
     * encryptors whose class name starts with the prefix, with the class
     * name of each one.
     */
    private static Map<Vector, String> utilVectors(final String prefix) throws Exception {
        final Map<Vector, String> result = new LinkedHashMap<Vector, String>();
        final Iterator<Map<String, String>> util =
            GoldenVectorIO.load("/golden/util-random.tsv").iterator();
        while (util.hasNext()) {
            final Map<String, String> r = util.next();
            final String kind = r.get("kind");
            if (r.get("class").startsWith(prefix) && !"password".equals(kind)
                    && !"pbe-string-default".equals(kind)) {
                result.put(new Vector(r, kind), r.get("class"));
            }
        }
        // 4 text + 5 binary + 5 integer + 6 decimal
        assertEquals(20, result.size());
        return result;
    }


    private void rotateDefaultToAes(final String legacy) {
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, AES_ALGORITHM,
                AlgorithmProfile.IV_GENERATOR_RANDOM, legacy);
    }


    /*
     * Standard and Pooled encryptors of every type, on pbe.default rotated
     * to AES with a random IV and the legacy entry PBEWithMD5AndDES::none,
     * decrypt the golden ciphertexts: the primary (AES) fails, the legacy
     * entry (DES, no IV) decrypts.
     */
    private void checkAesRotationDecryption(final boolean pooled) throws Exception {
        rotateDefaultToAes(LEGACY_NO_IV);
        final Iterator<Vector> iter = includedSaltLegacyVectors().iterator();
        while (iter.hasNext()) {
            final Vector v = iter.next();
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            final Target rotated = v.configure(newTarget(pooled, v.type), false, null);
            rotated.setCryptoProvider(recorder);
            // Pooled: every member falls back
            final int decryptions = (pooled ? POOL_SIZE : 1);
            for (int i = 0; i < decryptions; i++) {
                assertTrue(v.id, rotated.sameMessage(v.plaintext, rotated.decrypt(v.ciphertext)));
            }
            final List<RecordingCryptoProvider.Call> ciphers =
                recorder.getCalls(RecordingCryptoProvider.GET_CIPHER);
            assertEquals(v.id, 4 * decryptions, ciphers.size());
            assertEquals(v.id, AES_ALGORITHM, ciphers.get(0).getAlgorithm());
            assertEquals(v.id, LEGACY_ALGORITHM, ciphers.get(ciphers.size() - 1).getAlgorithm());
            // New encryptions use AES with a random IV and round-trip
            final Object message = rotated.message();
            final Object encrypted = rotated.encrypt(message);
            assertFalse(v.id, rotated.sameMessage(encrypted, rotated.encrypt(message)));
            assertTrue(v.id, rotated.sameMessage(message, rotated.decrypt(encrypted)));
        }
    }


    public void testAesRotationWithNoIvLegacyEntryStandardEncryptorsDecryptGoldenCiphertexts()
            throws Exception {
        checkAesRotationDecryption(false);
    }


    public void testAesRotationWithNoIvLegacyEntryPooledEncryptorsDecryptGoldenCiphertexts()
            throws Exception {
        checkAesRotationDecryption(true);
    }


    /*
     * After the AES rotation, new encryptions are AES with a random IV:
     * readable by an explicit AES + RandomIvGenerator encryptor (Standard
     * and Pooled), not by the old DES configuration.
     */
    public void testAesRotationEncryptsWithAesAndRandomIv() throws Exception {
        final boolean[] pooledFlags = {false, true};
        for (int p = 0; p < pooledFlags.length; p++) {
            for (int type = BYTE; type <= BIG_DECIMAL; type++) {
                rotateDefaultToAes(LEGACY_NO_IV);
                final Target rotated = newTarget(pooledFlags[p], type);
                rotated.setPassword(PASSWORD);
                final Object message = rotated.message();
                final Object encrypted = rotated.encrypt(message);
                setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, null);

                final SimpleStringPBEConfig aes = new SimpleStringPBEConfig();
                aes.setPassword(PASSWORD);
                aes.setAlgorithm(AES_ALGORITHM);
                aes.setIvGenerator(new RandomIvGenerator());
                final Target explicitAes = newTarget(false, type);
                explicitAes.setConfig(aes);
                assertTrue(rotated.toString(), explicitAes.sameMessage(message, explicitAes.decrypt(encrypted)));

                final Target des = newTarget(false, type);
                des.setPassword(PASSWORD);
                des.setAlgorithm(LEGACY_ALGORITHM);
                assertFalse(rotated.toString(), decrypts(des, encrypted, message));
            }
        }
    }


    /*
     * Negative control (why the IV component exists): with the legacy entry
     * PBEWithMD5AndDES, which inherits the primary's random IV generator,
     * the golden ciphertexts do not decrypt after the AES rotation.
     */
    public void testAesRotationWithInheritedIvLegacyEntryDoesNotDecryptGoldenCiphertexts()
            throws Exception {
        final String[] inheriting = {LEGACY_ALGORITHM, LEGACY_ALGORITHM + ":1000"};
        for (int i = 0; i < inheriting.length; i++) {
            rotateDefaultToAes(inheriting[i]);
            final Iterator<Vector> iter = includedSaltLegacyVectors().iterator();
            while (iter.hasNext()) {
                final Vector v = iter.next();
                final Target rotated = v.configure(newTarget(false, v.type), false, null);
                assertFalse(v.id, decrypts(rotated, v.ciphertext, v.plaintext));
            }
        }
    }


    /*
     * The Basic* util encryptors (profile pbe.basic) rotated to AES with a
     * random IV: the legacy entry PBEWithMD5AndDES::none keeps their golden
     * ciphertexts readable, new encryptions round-trip; without ":none" the
     * golden ciphertexts are not readable.
     */
    public void testBasicUtilEncryptorsAesRotationDecryptGoldenCiphertexts() throws Exception {
        final Map<Vector, String> vectors = utilVectors("Basic");

        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_BASIC, AES_ALGORITHM,
                AlgorithmProfile.IV_GENERATOR_RANDOM, LEGACY_NO_IV);
        Iterator<Map.Entry<Vector, String>> iter = vectors.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<Vector, String> entry = iter.next();
            final Vector v = entry.getKey();
            final Subject rotated = util(entry.getValue(), v.password);
            assertTrue(v.id, rotated.sameMessage(v.plaintext, rotated.decrypt(v.ciphertext)));
            final Object encrypted = rotated.encrypt(v.plaintext);
            assertFalse(v.id, rotated.sameMessage(encrypted, rotated.encrypt(v.plaintext)));
            assertTrue(v.id, rotated.sameMessage(v.plaintext, rotated.decrypt(encrypted)));
        }

        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_BASIC, AES_ALGORITHM,
                AlgorithmProfile.IV_GENERATOR_RANDOM, LEGACY_ALGORITHM);
        iter = vectors.entrySet().iterator();
        while (iter.hasNext()) {
            final Map.Entry<Vector, String> entry = iter.next();
            final Vector v = entry.getKey();
            final Subject rotated = util(entry.getValue(), v.password);
            assertFalse(v.id, decrypts(rotated, v.ciphertext, v.plaintext));
        }
    }


    /*
     * The reverse rotation: pbe.default keeps its built-in PBEWithMD5AndDES
     * without IV, and the legacy entry PBEWithHMACSHA512AndAES_256 with
     * ":random" decrypts the golden AES256* util ciphertexts (random salt
     * and IV) with Standard and Pooled encryptors; the primary still
     * encrypts with DES. Without ":random" they are not readable.
     */
    public void testNoIvPrimaryWithRandomIvLegacyEntryDecryptsAesGoldenCiphertexts() throws Exception {
        final Map<Vector, String> vectors = utilVectors("AES256");
        final boolean[] pooledFlags = {false, true};
        final String[] working = {AES_ALGORITHM + "::random", AES_ALGORITHM + ":1000:random"};
        for (int w = 0; w < working.length; w++) {
            setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, working[w]);
            for (int p = 0; p < pooledFlags.length; p++) {
                final Iterator<Vector> iter = vectors.keySet().iterator();
                while (iter.hasNext()) {
                    final Vector v = iter.next();
                    final Target target = v.configure(newTarget(pooledFlags[p], v.type), false, null);
                    final int decryptions = (pooledFlags[p] ? POOL_SIZE : 1);
                    for (int i = 0; i < decryptions; i++) {
                        assertTrue(v.id + " " + working[w],
                                target.sameMessage(v.plaintext, target.decrypt(v.ciphertext)));
                    }
                    // Round trip with the primary (DES, no IV)
                    final Object encrypted = target.encrypt(v.plaintext);
                    assertTrue(v.id, target.sameMessage(v.plaintext, target.decrypt(encrypted)));
                    final Target des = v.configure(newTarget(false, v.type), false, LEGACY_ALGORITHM);
                    assertTrue(v.id, des.sameMessage(v.plaintext, des.decrypt(encrypted)));
                }
            }
        }

        // Negative control: the AES entry inheriting the primary's NoIvGenerator
        setPBEProfileProperties(CryptoPolicy.PROFILE_PBE_DEFAULT, null, null, AES_ALGORITHM);
        final Iterator<Vector> iter = vectors.keySet().iterator();
        while (iter.hasNext()) {
            final Vector v = iter.next();
            final Target target = v.configure(newTarget(false, v.type), false, null);
            assertFalse(v.id, decrypts(target, v.ciphertext, v.plaintext));
        }
    }

}
