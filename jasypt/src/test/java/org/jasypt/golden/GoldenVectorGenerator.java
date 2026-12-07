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
package org.jasypt.golden;

import java.io.File;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.text.TextEncryptor;

/**
 * ONE-OFF generator of the golden vectors stored in
 * <tt>src/test/resources/golden</tt>. It was run once against the UNMODIFIED
 * jasypt code base, and its output was committed. It must NOT be re-run after
 * the crypto refactoring has started: the whole point of the vectors is to
 * pin the behaviour of the original code.
 * <p>
 * Not a test (no TestCase, name does not end in Test), so surefire ignores it.
 * <p>
 * Usage: <tt>java org.jasypt.golden.GoldenVectorGenerator [outputDir]</tt>
 * (default <tt>src/test/resources/golden</tt>).
 */
public final class GoldenVectorGenerator {

    /* ---------------------------------------------------------------- */
    /* Shared parameters (also referenced by the compatibility test)    */
    /* ---------------------------------------------------------------- */

    /** algorithm|provider|needsIv */
    static final String[][] PBE_ALGORITHMS = {
        {"PBEWithMD5AndDES", "default", "false"},
        {"PBEWithMD5AndTripleDES", "default", "false"},
        {"PBEWithSHA1AndDESede", "default", "false"},
        {"PBEWithSHA1AndRC2_40", "default", "false"},
        {"PBEWithHMACSHA512AndAES_256", "default", "true"},
        {"PBEWITHSHA256AND128BITAES-CBC-BC", "object:BC", "false"},
        {"PBEWITHSHA256AND128BITAES-CBC-BC", "name:BC", "false"},
    };

    static final int[] PBE_ITERATIONS = {1000, 1, 4096};
    /** ASCII only: SunJCE PBE key factories reject non-ASCII passwords. */
    static final String[] PBE_PASSWORDS = {
        "jasypt-golden-password",
        "p@ss w0rd ~`^{}[]|\\<>",
        "Another-Long-Password_With.Symbols!#%&/()=?0123456789",
    };
    static final String[] FIXED_MODES = {"hidden", "included"};
    static final String PBE_SALT = "GoldenSalt-0123456789abcdefGHIJKL";
    static final String PBE_IV = "GoldenIV-fedcba9876543210ZYXWVU";

    static final String[] STRING_PLAINTEXTS = {
        "",
        "a",
        "Hello, World! The quick brown fox jumps over the lazy dog.",
        "\u00e9t\u00e9 e\u0301 \u00d1and\u00fa \u4e2d\u6587 \u20ac \ud83d\ude00 \u0645\u0631\u062d\u0628\u0627",
    };
    static final String[] BIGINTEGER_PLAINTEXTS = {
        "0", "1", "-1", "123456789012345678901234567890", "-987654321",
    };
    static final String[] BIGDECIMAL_PLAINTEXTS = {
        "0", "0.00", "-1.5", "3.14159265358979", "-123456789.000123", "1E+10",
    };

    static final String[] DIGEST_ALGORITHMS = {"MD5", "SHA-1", "SHA-256"};
    static final int[] DIGEST_ITERATIONS = {1, 1000, 100000};
    static final int[] DIGEST_SALT_SIZES = {0, 8, 16};
    static final String[] OUTPUT_TYPES = {"base64", "hexadecimal"};
    static final String DIGEST_SALT = "GoldenDigestSalt-0123456789";
    static final String[] DIGEST_PLAINTEXTS = {
        "",
        "jasypt",
        "\u00e9t\u00e9 e\u0301 \u4e2d\u6587 \ud83d\ude00",
    };
    static final String DIGEST_WRONG = "jasypt-wrong";

    /** ASCII only: SunJCE PBE key factories reject non-ASCII passwords. */
    static final String UTIL_PASSWORD = "util-golden-password ~!@#";
    static final String UTIL_WRONG_PASSWORD = "util-wrong-password";

    static final String[] UTIL_TEXT = {
        "BasicTextEncryptor", "StrongTextEncryptor", "AES256TextEncryptor"};
    static final String[] UTIL_BINARY = {
        "BasicBinaryEncryptor", "StrongBinaryEncryptor", "AES256BinaryEncryptor"};
    static final String[] UTIL_INTEGER = {
        "BasicIntegerNumberEncryptor", "StrongIntegerNumberEncryptor", "AES256IntegerNumberEncryptor"};
    static final String[] UTIL_DECIMAL = {
        "BasicDecimalNumberEncryptor", "StrongDecimalNumberEncryptor", "AES256DecimalNumberEncryptor"};
    static final String[] UTIL_PASSWORD_ENCRYPTORS = {
        "BasicPasswordEncryptor",
        "StrongPasswordEncryptor",
        "ConfigurablePasswordEncryptor",
        "ConfigurablePasswordEncryptor:SHA-1",
        "ConfigurablePasswordEncryptor:plainDigest",
        "ConfigurablePasswordEncryptor:SHA-256:hexadecimal",
        "RFC2307MD5PasswordEncryptor",
        "RFC2307SMD5PasswordEncryptor",
        "RFC2307SHAPasswordEncryptor",
        "RFC2307SSHAPasswordEncryptor",
    };
    static final String[] UTIL_DIGESTER_ALGORITHMS = {"default", "SHA-1", "SHA-256"};

    private GoldenVectorGenerator() {
        super();
    }

    static byte[][] bytePlaintexts() {
        final byte[] all = new byte[256];
        for (int i = 0; i < all.length; i++) {
            all[i] = (byte) i;
        }
        return new byte[][] {
            new byte[0],
            new byte[] {0},
            GoldenVectorIO.utf8("hello golden vectors"),
            all,
            GoldenVectorIO.utf8(STRING_PLAINTEXTS[3]),
        };
    }

    public static void main(final String[] args) throws Exception {
        final File dir = new File(args.length > 0 ? args[0] : "src/test/resources/golden");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException("Cannot create " + dir);
        }
        GoldenVectorFactory.ensureBouncyCastleRegistered();
        final long start = System.currentTimeMillis();

        write(dir, "pbe.tsv",
              "deterministic PBE vectors (fixed salt/IV) for StandardPBE{Byte,String,BigInteger,BigDecimal}Encryptor",
              generatePbe());
        write(dir, "digest-string.tsv",
              "deterministic StandardStringDigester vectors (fixed salt)", generateStringDigests());
        write(dir, "digest-byte.tsv",
              "deterministic StandardByteDigester vectors (fixed salt)", generateByteDigests());
        write(dir, "util-random.tsv",
              "random-salt vectors from util text/binary/numeric/password encryptors and default StandardPBEStringEncryptor",
              generateUtilRandom());
        write(dir, "util-digester.tsv",
              "deterministic org.jasypt.util.digest.Digester vectors", generateUtilDigester());

        System.out.println("Done in " + (System.currentTimeMillis() - start) + " ms");
    }

    private static void write(final File dir, final String name, final String description,
            final List<Map<String, String>> records) throws Exception {
        final Set<String> ids = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = records.iterator(); it.hasNext();) {
            final String id = it.next().get("id");
            if (!ids.add(id)) {
                throw new IllegalStateException("Duplicate id " + id);
            }
        }
        GoldenVectorIO.write(new File(dir, name), description, records);
        System.out.println(name + ": " + records.size() + " vectors");
    }

    private static void check(final boolean cond, final Map<String, String> r, final String what) {
        if (!cond) {
            throw new IllegalStateException("Self-check failed for " + r.get("id") + ": " + what);
        }
    }

    /* ---------------------------------------------------------------- */
    /* PBE                                                              */
    /* ---------------------------------------------------------------- */

    private static Map<String, String> pbeRecord(final String encType, final String outputType,
            final String[] alg, final int iterIndex, final String fixedMode, final int ptIndex) {
        final String providerTag = alg[1].replace(':', '-');
        final String id = "pbe-" + encType + (outputType == null ? "" : "-" + outputType)
                + "-" + alg[0] + "-" + providerTag + "-i" + PBE_ITERATIONS[iterIndex]
                + "-" + fixedMode + "-p" + ptIndex;
        final Map<String, String> r = GoldenVectorIO.record(id);
        r.put("encryptor", encType);
        if (outputType != null) {
            r.put("outputType", outputType);
        }
        r.put("algorithm", alg[0]);
        r.put("provider", alg[1]);
        r.put("iterations", String.valueOf(PBE_ITERATIONS[iterIndex]));
        r.put("fixedMode", fixedMode);
        r.put("saltB64", GoldenVectorIO.textB64(PBE_SALT));
        r.put("ivB64", Boolean.valueOf(alg[2]).booleanValue() ? GoldenVectorIO.textB64(PBE_IV) : "none");
        r.put("passwordB64", GoldenVectorIO.textB64(PBE_PASSWORDS[iterIndex]));
        return r;
    }

    private static List<Map<String, String>> generatePbe() {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        final byte[][] bytePts = bytePlaintexts();
        for (int a = 0; a < PBE_ALGORITHMS.length; a++) {
            final String[] alg = PBE_ALGORITHMS[a];
            for (int it = 0; it < PBE_ITERATIONS.length; it++) {
                for (int f = 0; f < FIXED_MODES.length; f++) {
                    final String fm = FIXED_MODES[f];
                    // byte[]
                    for (int p = 0; p < bytePts.length; p++) {
                        final Map<String, String> r = pbeRecord("byte", null, alg, it, fm, p);
                        final byte[] enc = GoldenVectorFactory.pbeByte(r).encrypt(bytePts[p]);
                        r.put("plaintextB64", GoldenVectorIO.b64(bytePts[p]));
                        r.put("ciphertextB64", GoldenVectorIO.b64(enc));
                        final StandardPBEByteEncryptor d = GoldenVectorFactory.pbeByte(r);
                        check(Arrays.equals(bytePts[p], d.decrypt(enc)), r, "decrypt");
                        check(Arrays.equals(enc, d.encrypt(bytePts[p])), r, "deterministic");
                        out.add(r);
                    }
                    // String base64 / hexadecimal
                    for (int o = 0; o < OUTPUT_TYPES.length; o++) {
                        for (int p = 0; p < STRING_PLAINTEXTS.length; p++) {
                            final Map<String, String> r = pbeRecord("string", OUTPUT_TYPES[o], alg, it, fm, p);
                            final String enc = GoldenVectorFactory.pbeString(r).encrypt(STRING_PLAINTEXTS[p]);
                            r.put("plaintextB64", GoldenVectorIO.textB64(STRING_PLAINTEXTS[p]));
                            r.put("ciphertext", enc);
                            final StandardPBEStringEncryptor d = GoldenVectorFactory.pbeString(r);
                            check(STRING_PLAINTEXTS[p].equals(d.decrypt(enc)), r, "decrypt");
                            check(enc.equals(d.encrypt(STRING_PLAINTEXTS[p])), r, "deterministic");
                            out.add(r);
                        }
                    }
                    // BigInteger
                    for (int p = 0; p < BIGINTEGER_PLAINTEXTS.length; p++) {
                        final Map<String, String> r = pbeRecord("biginteger", null, alg, it, fm, p);
                        final BigInteger pt = new BigInteger(BIGINTEGER_PLAINTEXTS[p]);
                        final BigInteger enc = GoldenVectorFactory.pbeBigInteger(r).encrypt(pt);
                        r.put("plaintext", pt.toString());
                        r.put("ciphertext", enc.toString());
                        final StandardPBEBigIntegerEncryptor d = GoldenVectorFactory.pbeBigInteger(r);
                        check(pt.equals(d.decrypt(enc)), r, "decrypt");
                        check(enc.equals(d.encrypt(pt)), r, "deterministic");
                        out.add(r);
                    }
                    // BigDecimal
                    for (int p = 0; p < BIGDECIMAL_PLAINTEXTS.length; p++) {
                        final Map<String, String> r = pbeRecord("bigdecimal", null, alg, it, fm, p);
                        final BigDecimal pt = new BigDecimal(BIGDECIMAL_PLAINTEXTS[p]);
                        final BigDecimal enc = GoldenVectorFactory.pbeBigDecimal(r).encrypt(pt);
                        r.put("plaintext", pt.toString());
                        r.put("ciphertext", enc.toString());
                        final StandardPBEBigDecimalEncryptor d = GoldenVectorFactory.pbeBigDecimal(r);
                        check(pt.equals(d.decrypt(enc)), r, "decrypt");
                        check(enc.equals(d.encrypt(pt)), r, "deterministic");
                        out.add(r);
                    }
                }
            }
        }
        return out;
    }

    /* ---------------------------------------------------------------- */
    /* Digests                                                          */
    /* ---------------------------------------------------------------- */

    private static Map<String, String> digestRecord(final String type, final String alg, final int iter,
            final int saltSize, final String fm, final boolean invMsg, final boolean invRes,
            final String outputType, final int ptIndex) {
        final String id = "digest-" + type + "-" + alg + "-i" + iter + "-s" + saltSize + "-" + fm
                + "-m" + (invMsg ? "1" : "0") + "-r" + (invRes ? "1" : "0")
                + (outputType == null ? "" : "-" + outputType) + "-p" + ptIndex;
        final Map<String, String> r = GoldenVectorIO.record(id);
        r.put("digester", type);
        r.put("algorithm", alg);
        r.put("iterations", String.valueOf(iter));
        r.put("saltSize", String.valueOf(saltSize));
        r.put("fixedMode", fm);
        r.put("saltB64", GoldenVectorIO.textB64(DIGEST_SALT));
        r.put("invertMsg", String.valueOf(invMsg));
        r.put("invertResult", String.valueOf(invRes));
        if (outputType != null) {
            r.put("outputType", outputType);
        }
        return r;
    }

    private static List<Map<String, String>> generateStringDigests() {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        for (int a = 0; a < DIGEST_ALGORITHMS.length; a++) {
            for (int i = 0; i < DIGEST_ITERATIONS.length; i++) {
                for (int s = 0; s < DIGEST_SALT_SIZES.length; s++) {
                    for (int f = 0; f < FIXED_MODES.length; f++) {
                        for (int m = 0; m < 2; m++) {
                            for (int rr = 0; rr < 2; rr++) {
                                for (int o = 0; o < OUTPUT_TYPES.length; o++) {
                                    for (int p = 0; p < DIGEST_PLAINTEXTS.length; p++) {
                                        final Map<String, String> r = digestRecord("string",
                                                DIGEST_ALGORITHMS[a], DIGEST_ITERATIONS[i],
                                                DIGEST_SALT_SIZES[s], FIXED_MODES[f], m == 1, rr == 1,
                                                OUTPUT_TYPES[o], p);
                                        final StandardStringDigester d = GoldenVectorFactory.stringDigester(r);
                                        final String dig = d.digest(DIGEST_PLAINTEXTS[p]);
                                        r.put("plaintextB64", GoldenVectorIO.textB64(DIGEST_PLAINTEXTS[p]));
                                        r.put("wrongB64", GoldenVectorIO.textB64(DIGEST_WRONG));
                                        r.put("digest", dig);
                                        final StandardStringDigester v = GoldenVectorFactory.stringDigester(r);
                                        check(dig.equals(v.digest(DIGEST_PLAINTEXTS[p])), r, "deterministic");
                                        check(v.matches(DIGEST_PLAINTEXTS[p], dig), r, "matches");
                                        check(!v.matches(DIGEST_WRONG, dig), r, "wrong");
                                        out.add(r);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return out;
    }

    private static List<Map<String, String>> generateByteDigests() {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        final byte[][] pts = bytePlaintexts();
        final byte[] wrong = GoldenVectorIO.utf8(DIGEST_WRONG);
        for (int a = 0; a < DIGEST_ALGORITHMS.length; a++) {
            for (int i = 0; i < DIGEST_ITERATIONS.length; i++) {
                for (int s = 0; s < DIGEST_SALT_SIZES.length; s++) {
                    for (int f = 0; f < FIXED_MODES.length; f++) {
                        for (int m = 0; m < 2; m++) {
                            for (int rr = 0; rr < 2; rr++) {
                                // empty message and all-256-bytes message
                                final int[] ptIdx = {0, 3};
                                for (int pi = 0; pi < ptIdx.length; pi++) {
                                    final int p = ptIdx[pi];
                                    final Map<String, String> r = digestRecord("byte",
                                            DIGEST_ALGORITHMS[a], DIGEST_ITERATIONS[i],
                                            DIGEST_SALT_SIZES[s], FIXED_MODES[f], m == 1, rr == 1, null, p);
                                    final StandardByteDigester d = GoldenVectorFactory.byteDigester(r);
                                    final byte[] dig = d.digest(pts[p]);
                                    r.put("plaintextB64", GoldenVectorIO.b64(pts[p]));
                                    r.put("wrongB64", GoldenVectorIO.b64(wrong));
                                    r.put("digestB64", GoldenVectorIO.b64(dig));
                                    final StandardByteDigester v = GoldenVectorFactory.byteDigester(r);
                                    check(Arrays.equals(dig, v.digest(pts[p])), r, "deterministic");
                                    check(v.matches(pts[p], dig), r, "matches");
                                    check(!v.matches(wrong, dig), r, "wrong");
                                    out.add(r);
                                }
                            }
                        }
                    }
                }
            }
        }
        return out;
    }

    /* ---------------------------------------------------------------- */
    /* Util classes (random salt)                                       */
    /* ---------------------------------------------------------------- */

    private static Map<String, String> utilRecord(final String kind, final String cls, final int p) {
        final Map<String, String> r = GoldenVectorIO.record("util-" + kind + "-" + cls + "-p" + p);
        r.put("kind", kind);
        r.put("class", cls);
        return r;
    }

    private static List<Map<String, String>> generateUtilRandom() {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        final String pwB64 = GoldenVectorIO.textB64(UTIL_PASSWORD);
        final String wrongB64 = GoldenVectorIO.textB64(UTIL_WRONG_PASSWORD);

        for (int c = 0; c < UTIL_TEXT.length; c++) {
            for (int p = 0; p < STRING_PLAINTEXTS.length; p++) {
                final Map<String, String> r = utilRecord("text", UTIL_TEXT[c], p);
                final String enc = GoldenVectorFactory.textEncryptor(UTIL_TEXT[c], UTIL_PASSWORD)
                        .encrypt(STRING_PLAINTEXTS[p]);
                r.put("passwordB64", pwB64);
                r.put("wrongPasswordB64", wrongB64);
                r.put("plaintextB64", GoldenVectorIO.textB64(STRING_PLAINTEXTS[p]));
                r.put("ciphertext", enc);
                final TextEncryptor d = GoldenVectorFactory.textEncryptor(UTIL_TEXT[c], UTIL_PASSWORD);
                check(STRING_PLAINTEXTS[p].equals(d.decrypt(enc)), r, "decrypt");
                check(!wrongTextDecrypts(UTIL_TEXT[c], enc, STRING_PLAINTEXTS[p]), r, "wrong password");
                out.add(r);
            }
        }
        final byte[][] bytePts = bytePlaintexts();
        for (int c = 0; c < UTIL_BINARY.length; c++) {
            for (int p = 0; p < bytePts.length; p++) {
                final Map<String, String> r = utilRecord("binary", UTIL_BINARY[c], p);
                final byte[] enc = GoldenVectorFactory.binaryEncryptor(UTIL_BINARY[c], UTIL_PASSWORD)
                        .encrypt(bytePts[p]);
                r.put("passwordB64", pwB64);
                r.put("wrongPasswordB64", wrongB64);
                r.put("plaintextB64", GoldenVectorIO.b64(bytePts[p]));
                r.put("ciphertextB64", GoldenVectorIO.b64(enc));
                final BinaryEncryptor d = GoldenVectorFactory.binaryEncryptor(UTIL_BINARY[c], UTIL_PASSWORD);
                check(Arrays.equals(bytePts[p], d.decrypt(enc)), r, "decrypt");
                out.add(r);
            }
        }
        for (int c = 0; c < UTIL_INTEGER.length; c++) {
            for (int p = 0; p < BIGINTEGER_PLAINTEXTS.length; p++) {
                final Map<String, String> r = utilRecord("integer", UTIL_INTEGER[c], p);
                final BigInteger pt = new BigInteger(BIGINTEGER_PLAINTEXTS[p]);
                final BigInteger enc = GoldenVectorFactory.integerEncryptor(UTIL_INTEGER[c], UTIL_PASSWORD)
                        .encrypt(pt);
                r.put("passwordB64", pwB64);
                r.put("wrongPasswordB64", wrongB64);
                r.put("plaintext", pt.toString());
                r.put("ciphertext", enc.toString());
                final IntegerNumberEncryptor d =
                        GoldenVectorFactory.integerEncryptor(UTIL_INTEGER[c], UTIL_PASSWORD);
                check(pt.equals(d.decrypt(enc)), r, "decrypt");
                out.add(r);
            }
        }
        for (int c = 0; c < UTIL_DECIMAL.length; c++) {
            for (int p = 0; p < BIGDECIMAL_PLAINTEXTS.length; p++) {
                final Map<String, String> r = utilRecord("decimal", UTIL_DECIMAL[c], p);
                final BigDecimal pt = new BigDecimal(BIGDECIMAL_PLAINTEXTS[p]);
                final BigDecimal enc = GoldenVectorFactory.decimalEncryptor(UTIL_DECIMAL[c], UTIL_PASSWORD)
                        .encrypt(pt);
                r.put("passwordB64", pwB64);
                r.put("wrongPasswordB64", wrongB64);
                r.put("plaintext", pt.toString());
                r.put("ciphertext", enc.toString());
                final DecimalNumberEncryptor d =
                        GoldenVectorFactory.decimalEncryptor(UTIL_DECIMAL[c], UTIL_PASSWORD);
                check(pt.equals(d.decrypt(enc)), r, "decrypt");
                out.add(r);
            }
        }
        for (int c = 0; c < UTIL_PASSWORD_ENCRYPTORS.length; c++) {
            final String variant = UTIL_PASSWORD_ENCRYPTORS[c];
            for (int p = 0; p < DIGEST_PLAINTEXTS.length; p++) {
                final Map<String, String> r = utilRecord("password", variant, p);
                final PasswordEncryptor e = GoldenVectorFactory.passwordEncryptor(variant);
                final String enc = e.encryptPassword(DIGEST_PLAINTEXTS[p]);
                final String again = GoldenVectorFactory.passwordEncryptor(variant)
                        .encryptPassword(DIGEST_PLAINTEXTS[p]);
                r.put("plaintextB64", GoldenVectorIO.textB64(DIGEST_PLAINTEXTS[p]));
                r.put("wrongB64", GoldenVectorIO.textB64(DIGEST_WRONG));
                r.put("deterministic", String.valueOf(enc.equals(again)));
                r.put("ciphertext", enc);
                final PasswordEncryptor v = GoldenVectorFactory.passwordEncryptor(variant);
                check(v.checkPassword(DIGEST_PLAINTEXTS[p], enc), r, "check");
                check(!v.checkPassword(DIGEST_WRONG, enc), r, "wrong");
                out.add(r);
            }
        }
        // Default StandardPBEStringEncryptor (random salt, PBEWithMD5AndDES)
        for (int p = 0; p < STRING_PLAINTEXTS.length; p++) {
            final Map<String, String> r = utilRecord("pbe-string-default", "StandardPBEStringEncryptor", p);
            final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
            e.setPassword(UTIL_PASSWORD);
            final String enc = e.encrypt(STRING_PLAINTEXTS[p]);
            r.put("passwordB64", pwB64);
            r.put("wrongPasswordB64", wrongB64);
            r.put("plaintextB64", GoldenVectorIO.textB64(STRING_PLAINTEXTS[p]));
            r.put("ciphertext", enc);
            final StandardPBEStringEncryptor d = new StandardPBEStringEncryptor();
            d.setPassword(UTIL_PASSWORD);
            check(STRING_PLAINTEXTS[p].equals(d.decrypt(enc)), r, "decrypt");
            out.add(r);
        }
        return out;
    }

    private static boolean wrongTextDecrypts(final String cls, final String enc, final String pt) {
        try {
            return pt.equals(GoldenVectorFactory.textEncryptor(cls, UTIL_WRONG_PASSWORD).decrypt(enc));
        } catch (final RuntimeException e) {
            return false;
        }
    }

    private static List<Map<String, String>> generateUtilDigester() {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        final byte[][] pts = bytePlaintexts();
        for (int a = 0; a < UTIL_DIGESTER_ALGORITHMS.length; a++) {
            final String alg = UTIL_DIGESTER_ALGORITHMS[a];
            for (int p = 0; p < pts.length; p++) {
                final Map<String, String> r = GoldenVectorIO.record("util-digester-" + alg + "-p" + p);
                r.put("algorithm", alg);
                final byte[] dig = newDigester(alg).digest(pts[p]);
                r.put("plaintextB64", GoldenVectorIO.b64(pts[p]));
                r.put("digestB64", GoldenVectorIO.b64(dig));
                r.put("digestHex", GoldenVectorIO.hex(dig));
                check(Arrays.equals(dig, newDigester(alg).digest(pts[p])), r, "deterministic");
                out.add(r);
            }
        }
        return out;
    }

    static Digester newDigester(final String alg) {
        return "default".equals(alg) ? new Digester() : new Digester(alg);
    }

}
