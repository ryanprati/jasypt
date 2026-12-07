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

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import junit.framework.TestCase;

import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.text.TextEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;

/**
 * Backward-compatibility regression gate: replays every golden vector under
 * <tt>/golden/</tt> (generated once from the unmodified code by
 * {@link GoldenVectorGenerator}).
 * <ul>
 *   <li>Deterministic vectors (fixed salt/IV PBE, digests, util Digester,
 *       unsalted password encryptors) must re-encrypt/re-digest to exactly
 *       the stored output, and decrypt/match back to the plaintext.</li>
 *   <li>Random-salt vectors must decrypt / checkPassword to the stored
 *       plaintext, and must NOT do so with a wrong password.</li>
 * </ul>
 * Every failure message names the vector id. Missing/empty/truncated
 * vector files, or missing categories, fail the test.
 */
public class GoldenVectorCompatibilityTest extends TestCase {

    private static final int MAX_REPORTED = 25;

    private static final String[] PBE_ALG_PROVIDERS = {
        "PBEWithMD5AndDES|default",
        "PBEWithMD5AndTripleDES|default",
        "PBEWithSHA1AndDESede|default",
        "PBEWithSHA1AndRC2_40|default",
        "PBEWithHMACSHA512AndAES_256|default",
        "PBEWITHSHA256AND128BITAES-CBC-BC|object:BC",
        "PBEWITHSHA256AND128BITAES-CBC-BC|name:BC",
    };

    protected void setUp() throws Exception {
        super.setUp();
        GoldenVectorFactory.ensureBouncyCastleRegistered();
    }

    /* ---------------------------------------------------------------- */
    /* Helpers                                                          */
    /* ---------------------------------------------------------------- */

    private static List<Map<String, String>> load(final String file) throws Exception {
        final List<Map<String, String>> all = GoldenVectorIO.load("/golden/" + file);
        final Set<String> ids = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = all.iterator(); it.hasNext();) {
            final String id = it.next().get("id");
            if (!ids.add(id)) {
                fail(file + ": duplicate vector id " + id);
            }
        }
        return all;
    }

    private static List<Map<String, String>> filter(final List<Map<String, String>> all,
            final String key, final String value) {
        final List<Map<String, String>> out = new ArrayList<Map<String, String>>();
        for (final Iterator<Map<String, String>> it = all.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            if (value.equals(r.get(key))) {
                out.add(r);
            }
        }
        return out;
    }

    private static void assertCount(final String category, final int expected,
            final List<Map<String, String>> vectors) {
        assertEquals("Unexpected number of golden vectors for category " + category,
                expected, vectors.size());
    }

    private static void assertPbeCoverage(final String category, final List<Map<String, String>> vectors) {
        final Map<String, Integer> counts = new TreeMap<String, Integer>();
        for (final Iterator<Map<String, String>> it = vectors.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            final String k = r.get("algorithm") + "|" + r.get("provider");
            final Integer c = counts.get(k);
            counts.put(k, Integer.valueOf(c == null ? 1 : c.intValue() + 1));
        }
        final Set<String> expected = new HashSet<String>(Arrays.asList(PBE_ALG_PROVIDERS));
        assertEquals("Algorithm/provider coverage for " + category + ": " + counts,
                expected, counts.keySet());
    }

    private static void report(final String category, final int total, final List<String> failures) {
        if (failures.isEmpty()) {
            return;
        }
        final StringBuffer sb = new StringBuffer();
        sb.append(failures.size()).append(" of ").append(total)
          .append(" golden vectors FAILED in category ").append(category).append(":");
        for (int i = 0; i < failures.size() && i < MAX_REPORTED; i++) {
            sb.append("\n  ").append(failures.get(i));
        }
        if (failures.size() > MAX_REPORTED) {
            sb.append("\n  ... (").append(failures.size() - MAX_REPORTED).append(" more)");
        }
        fail(sb.toString());
    }

    private static String describe(final Throwable t) {
        return t.getClass().getName() + ": " + t.getMessage();
    }

    private static String g(final Map<String, String> r, final String k) {
        return GoldenVectorIO.get(r, k);
    }

    /* ---------------------------------------------------------------- */
    /* Deterministic PBE                                                */
    /* ---------------------------------------------------------------- */

    public void testPbeByteVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("pbe.tsv"), "encryptor", "byte");
        assertCount("pbe byte", 210, vs);
        assertPbeCoverage("pbe byte", vs);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final byte[] pt = GoldenVectorIO.unb64(g(r, "plaintextB64"));
                final byte[] ct = GoldenVectorIO.unb64(g(r, "ciphertextB64"));
                final byte[] enc = GoldenVectorFactory.pbeByte(r).encrypt(pt);
                if (!Arrays.equals(ct, enc)) {
                    failures.add(r.get("id") + ": encrypt mismatch, expected "
                            + g(r, "ciphertextB64") + " got " + GoldenVectorIO.b64(enc));
                }
                final byte[] dec = GoldenVectorFactory.pbeByte(r).decrypt(ct);
                if (!Arrays.equals(pt, dec)) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("pbe byte", vs.size(), failures);
    }

    private void checkPbeString(final String outputType, final int expected) throws Exception {
        final String category = "pbe string " + outputType;
        final List<Map<String, String>> vs =
            filter(filter(load("pbe.tsv"), "encryptor", "string"), "outputType", outputType);
        assertCount(category, expected, vs);
        assertPbeCoverage(category, vs);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String pt = GoldenVectorIO.textFromB64(g(r, "plaintextB64"));
                final String ct = g(r, "ciphertext");
                final String enc = GoldenVectorFactory.pbeString(r).encrypt(pt);
                if (!ct.equals(enc)) {
                    failures.add(r.get("id") + ": encrypt mismatch, expected " + ct + " got " + enc);
                }
                final String dec = GoldenVectorFactory.pbeString(r).decrypt(ct);
                if (!pt.equals(dec)) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report(category, vs.size(), failures);
    }

    public void testPbeStringBase64Vectors() throws Exception {
        checkPbeString("base64", 168);
    }

    public void testPbeStringHexadecimalVectors() throws Exception {
        checkPbeString("hexadecimal", 168);
    }

    public void testPbeBigIntegerVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("pbe.tsv"), "encryptor", "biginteger");
        assertCount("pbe biginteger", 210, vs);
        assertPbeCoverage("pbe biginteger", vs);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final BigInteger pt = new BigInteger(g(r, "plaintext"));
                final BigInteger ct = new BigInteger(g(r, "ciphertext"));
                final BigInteger enc = GoldenVectorFactory.pbeBigInteger(r).encrypt(pt);
                if (!ct.equals(enc)) {
                    failures.add(r.get("id") + ": encrypt mismatch, expected " + ct + " got " + enc);
                }
                final BigInteger dec = GoldenVectorFactory.pbeBigInteger(r).decrypt(ct);
                if (!pt.equals(dec)) {
                    failures.add(r.get("id") + ": decrypt mismatch, got " + dec);
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("pbe biginteger", vs.size(), failures);
    }

    public void testPbeBigDecimalVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("pbe.tsv"), "encryptor", "bigdecimal");
        assertCount("pbe bigdecimal", 252, vs);
        assertPbeCoverage("pbe bigdecimal", vs);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final BigDecimal pt = new BigDecimal(g(r, "plaintext"));
                final BigDecimal ct = new BigDecimal(g(r, "ciphertext"));
                final BigDecimal enc = GoldenVectorFactory.pbeBigDecimal(r).encrypt(pt);
                // equals() is scale-sensitive, as is the toString() comparison
                if (!ct.equals(enc) || !g(r, "ciphertext").equals(enc.toString())) {
                    failures.add(r.get("id") + ": encrypt mismatch, expected " + ct + " got " + enc);
                }
                final BigDecimal dec = GoldenVectorFactory.pbeBigDecimal(r).decrypt(ct);
                if (!pt.equals(dec) || !g(r, "plaintext").equals(dec.toString())) {
                    failures.add(r.get("id") + ": decrypt mismatch, got " + dec);
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("pbe bigdecimal", vs.size(), failures);
    }

    /* ---------------------------------------------------------------- */
    /* Deterministic digests                                            */
    /* ---------------------------------------------------------------- */

    private static void assertDigestCoverage(final String category, final List<Map<String, String>> vs,
            final boolean withOutputType) {
        final Set<String> seen = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            seen.add(r.get("algorithm") + "|" + r.get("iterations") + "|" + r.get("saltSize") + "|"
                    + r.get("fixedMode") + "|" + r.get("invertMsg") + "|" + r.get("invertResult")
                    + (withOutputType ? "|" + r.get("outputType") : ""));
        }
        final String[] algs = {"MD5", "SHA-1", "SHA-256"};
        final String[] iters = {"1", "1000", "100000"};
        final String[] salts = {"0", "8", "16"};
        final String[] modes = {"hidden", "included"};
        final String[] bools = {"true", "false"};
        final String[] outs = withOutputType ? new String[] {"base64", "hexadecimal"} : new String[] {null};
        for (int a = 0; a < algs.length; a++) {
            for (int i = 0; i < iters.length; i++) {
                for (int s = 0; s < salts.length; s++) {
                    for (int f = 0; f < modes.length; f++) {
                        for (int m = 0; m < 2; m++) {
                            for (int rr = 0; rr < 2; rr++) {
                                for (int o = 0; o < outs.length; o++) {
                                    final String k = algs[a] + "|" + iters[i] + "|" + salts[s] + "|"
                                            + modes[f] + "|" + bools[m] + "|" + bools[rr]
                                            + (withOutputType ? "|" + outs[o] : "");
                                    assertTrue(category + ": missing combination " + k, seen.contains(k));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    public void testStringDigestVectors() throws Exception {
        final List<Map<String, String>> vs = load("digest-string.tsv");
        assertCount("digest string", 1296, vs);
        assertDigestCoverage("digest string", vs, true);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                assertEquals("string", g(r, "digester"));
                final String pt = GoldenVectorIO.textFromB64(g(r, "plaintextB64"));
                final String wrong = GoldenVectorIO.textFromB64(g(r, "wrongB64"));
                final String expected = g(r, "digest");
                final String dig = GoldenVectorFactory.stringDigester(r).digest(pt);
                if (!expected.equals(dig)) {
                    failures.add(r.get("id") + ": digest mismatch, expected " + expected + " got " + dig);
                }
                if (!GoldenVectorFactory.stringDigester(r).matches(pt, expected)) {
                    failures.add(r.get("id") + ": matches() returned false");
                }
                if (GoldenVectorFactory.stringDigester(r).matches(wrong, expected)) {
                    failures.add(r.get("id") + ": matches() returned true for wrong message");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("digest string", vs.size(), failures);
    }

    public void testByteDigestVectors() throws Exception {
        final List<Map<String, String>> vs = load("digest-byte.tsv");
        assertCount("digest byte", 432, vs);
        assertDigestCoverage("digest byte", vs, false);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                assertEquals("byte", g(r, "digester"));
                final byte[] pt = GoldenVectorIO.unb64(g(r, "plaintextB64"));
                final byte[] wrong = GoldenVectorIO.unb64(g(r, "wrongB64"));
                final byte[] expected = GoldenVectorIO.unb64(g(r, "digestB64"));
                final byte[] dig = GoldenVectorFactory.byteDigester(r).digest(pt);
                if (!Arrays.equals(expected, dig)) {
                    failures.add(r.get("id") + ": digest mismatch, expected " + g(r, "digestB64")
                            + " got " + GoldenVectorIO.b64(dig));
                }
                if (!GoldenVectorFactory.byteDigester(r).matches(pt, expected)) {
                    failures.add(r.get("id") + ": matches() returned false");
                }
                if (GoldenVectorFactory.byteDigester(r).matches(wrong, expected)) {
                    failures.add(r.get("id") + ": matches() returned true for wrong message");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("digest byte", vs.size(), failures);
    }

    public void testUtilDigesterVectors() throws Exception {
        final List<Map<String, String>> vs = load("util-digester.tsv");
        assertCount("util digester", 15, vs);
        final List<String> failures = new ArrayList<String>();
        final Set<String> algs = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                algs.add(g(r, "algorithm"));
                final byte[] pt = GoldenVectorIO.unb64(g(r, "plaintextB64"));
                final byte[] expected = GoldenVectorIO.unb64(g(r, "digestB64"));
                final byte[] dig = GoldenVectorGenerator.newDigester(g(r, "algorithm")).digest(pt);
                if (!Arrays.equals(expected, dig) || !g(r, "digestHex").equals(GoldenVectorIO.hex(dig))) {
                    failures.add(r.get("id") + ": digest mismatch, expected " + g(r, "digestHex")
                            + " got " + GoldenVectorIO.hex(dig));
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        assertEquals(new HashSet<String>(Arrays.asList(new String[] {"default", "SHA-1", "SHA-256"})), algs);
        report("util digester", vs.size(), failures);
    }

    /* ---------------------------------------------------------------- */
    /* Random-salt util vectors                                         */
    /* ---------------------------------------------------------------- */

    private static void assertClasses(final String category, final List<Map<String, String>> vs,
            final String[] expected) {
        final Set<String> seen = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            seen.add(it.next().get("class"));
        }
        assertEquals("Classes covered by " + category,
                new HashSet<String>(Arrays.asList(expected)), seen);
    }

    public void testUtilTextVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "text");
        assertCount("util text", 12, vs);
        assertClasses("util text", vs, new String[] {
            "BasicTextEncryptor", "StrongTextEncryptor", "AES256TextEncryptor"});
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String cls = g(r, "class");
                final String pw = GoldenVectorIO.textFromB64(g(r, "passwordB64"));
                final String wrongPw = GoldenVectorIO.textFromB64(g(r, "wrongPasswordB64"));
                final String pt = GoldenVectorIO.textFromB64(g(r, "plaintextB64"));
                final String ct = g(r, "ciphertext");
                final TextEncryptor e = GoldenVectorFactory.textEncryptor(cls, pw);
                if (!pt.equals(e.decrypt(ct))) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
                // Fresh encryption must also round-trip
                if (!pt.equals(GoldenVectorFactory.textEncryptor(cls, pw).decrypt(e.encrypt(pt)))) {
                    failures.add(r.get("id") + ": fresh round-trip failed");
                }
                boolean wrongOk;
                try {
                    wrongOk = pt.equals(GoldenVectorFactory.textEncryptor(cls, wrongPw).decrypt(ct));
                } catch (final RuntimeException ex) {
                    wrongOk = false;
                }
                if (wrongOk) {
                    failures.add(r.get("id") + ": wrong password decrypted to plaintext");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("util text", vs.size(), failures);
    }

    public void testUtilBinaryVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "binary");
        assertCount("util binary", 15, vs);
        assertClasses("util binary", vs, new String[] {
            "BasicBinaryEncryptor", "StrongBinaryEncryptor", "AES256BinaryEncryptor"});
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String cls = g(r, "class");
                final String pw = GoldenVectorIO.textFromB64(g(r, "passwordB64"));
                final String wrongPw = GoldenVectorIO.textFromB64(g(r, "wrongPasswordB64"));
                final byte[] pt = GoldenVectorIO.unb64(g(r, "plaintextB64"));
                final byte[] ct = GoldenVectorIO.unb64(g(r, "ciphertextB64"));
                final BinaryEncryptor e = GoldenVectorFactory.binaryEncryptor(cls, pw);
                if (!Arrays.equals(pt, e.decrypt(ct))) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
                if (!Arrays.equals(pt, GoldenVectorFactory.binaryEncryptor(cls, pw).decrypt(e.encrypt(pt)))) {
                    failures.add(r.get("id") + ": fresh round-trip failed");
                }
                boolean wrongOk;
                try {
                    wrongOk = Arrays.equals(pt, GoldenVectorFactory.binaryEncryptor(cls, wrongPw).decrypt(ct));
                } catch (final RuntimeException ex) {
                    wrongOk = false;
                }
                if (wrongOk) {
                    failures.add(r.get("id") + ": wrong password decrypted to plaintext");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("util binary", vs.size(), failures);
    }

    public void testUtilIntegerNumberVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "integer");
        assertCount("util integer", 15, vs);
        assertClasses("util integer", vs, new String[] {
            "BasicIntegerNumberEncryptor", "StrongIntegerNumberEncryptor", "AES256IntegerNumberEncryptor"});
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String cls = g(r, "class");
                final String pw = GoldenVectorIO.textFromB64(g(r, "passwordB64"));
                final String wrongPw = GoldenVectorIO.textFromB64(g(r, "wrongPasswordB64"));
                final BigInteger pt = new BigInteger(g(r, "plaintext"));
                final BigInteger ct = new BigInteger(g(r, "ciphertext"));
                final IntegerNumberEncryptor e = GoldenVectorFactory.integerEncryptor(cls, pw);
                if (!pt.equals(e.decrypt(ct))) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
                if (!pt.equals(GoldenVectorFactory.integerEncryptor(cls, pw).decrypt(e.encrypt(pt)))) {
                    failures.add(r.get("id") + ": fresh round-trip failed");
                }
                boolean wrongOk;
                try {
                    wrongOk = pt.equals(GoldenVectorFactory.integerEncryptor(cls, wrongPw).decrypt(ct));
                } catch (final RuntimeException ex) {
                    wrongOk = false;
                }
                if (wrongOk) {
                    failures.add(r.get("id") + ": wrong password decrypted to plaintext");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("util integer", vs.size(), failures);
    }

    public void testUtilDecimalNumberVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "decimal");
        assertCount("util decimal", 18, vs);
        assertClasses("util decimal", vs, new String[] {
            "BasicDecimalNumberEncryptor", "StrongDecimalNumberEncryptor", "AES256DecimalNumberEncryptor"});
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String cls = g(r, "class");
                final String pw = GoldenVectorIO.textFromB64(g(r, "passwordB64"));
                final String wrongPw = GoldenVectorIO.textFromB64(g(r, "wrongPasswordB64"));
                final BigDecimal pt = new BigDecimal(g(r, "plaintext"));
                final BigDecimal ct = new BigDecimal(g(r, "ciphertext"));
                final DecimalNumberEncryptor e = GoldenVectorFactory.decimalEncryptor(cls, pw);
                final BigDecimal dec = e.decrypt(ct);
                if (!pt.equals(dec) || !g(r, "plaintext").equals(dec.toString())) {
                    failures.add(r.get("id") + ": decrypt mismatch, got " + dec);
                }
                if (!pt.equals(GoldenVectorFactory.decimalEncryptor(cls, pw).decrypt(e.encrypt(pt)))) {
                    failures.add(r.get("id") + ": fresh round-trip failed");
                }
                boolean wrongOk;
                try {
                    wrongOk = pt.equals(GoldenVectorFactory.decimalEncryptor(cls, wrongPw).decrypt(ct));
                } catch (final RuntimeException ex) {
                    wrongOk = false;
                }
                if (wrongOk) {
                    failures.add(r.get("id") + ": wrong password decrypted to plaintext");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("util decimal", vs.size(), failures);
    }

    public void testUtilPasswordVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "password");
        assertCount("util password", 30, vs);
        assertClasses("util password", vs, new String[] {
            "BasicPasswordEncryptor",
            "StrongPasswordEncryptor",
            "ConfigurablePasswordEncryptor",
            "ConfigurablePasswordEncryptor:SHA-1",
            "ConfigurablePasswordEncryptor:plainDigest",
            "ConfigurablePasswordEncryptor:SHA-256:hexadecimal",
            "RFC2307MD5PasswordEncryptor",
            "RFC2307SMD5PasswordEncryptor",
            "RFC2307SHAPasswordEncryptor",
            "RFC2307SSHAPasswordEncryptor"});
        final List<String> failures = new ArrayList<String>();
        int deterministic = 0;
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String variant = g(r, "class");
                final String pt = GoldenVectorIO.textFromB64(g(r, "plaintextB64"));
                final String wrong = GoldenVectorIO.textFromB64(g(r, "wrongB64"));
                final String ct = g(r, "ciphertext");
                final PasswordEncryptor e = GoldenVectorFactory.passwordEncryptor(variant);
                if (!e.checkPassword(pt, ct)) {
                    failures.add(r.get("id") + ": checkPassword returned false");
                }
                if (e.checkPassword(wrong, ct)) {
                    failures.add(r.get("id") + ": checkPassword returned true for wrong password");
                }
                if (!e.checkPassword(pt, GoldenVectorFactory.passwordEncryptor(variant).encryptPassword(pt))) {
                    failures.add(r.get("id") + ": fresh round-trip failed");
                }
                if (Boolean.valueOf(g(r, "deterministic")).booleanValue()) {
                    deterministic++;
                    final String enc = GoldenVectorFactory.passwordEncryptor(variant).encryptPassword(pt);
                    if (!ct.equals(enc)) {
                        failures.add(r.get("id") + ": encryptPassword mismatch, expected " + ct + " got " + enc);
                    }
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        // plainDigest, RFC2307 MD5 and RFC2307 SHA are unsalted -> byte-for-byte
        assertEquals("deterministic password vectors", 9, deterministic);
        report("util password", vs.size(), failures);
    }

    public void testDefaultPbeStringEncryptorRandomSaltVectors() throws Exception {
        final List<Map<String, String>> vs = filter(load("util-random.tsv"), "kind", "pbe-string-default");
        assertCount("pbe string default (random salt)", 4, vs);
        final List<String> failures = new ArrayList<String>();
        for (final Iterator<Map<String, String>> it = vs.iterator(); it.hasNext();) {
            final Map<String, String> r = it.next();
            try {
                final String pt = GoldenVectorIO.textFromB64(g(r, "plaintextB64"));
                final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
                e.setPassword(GoldenVectorIO.textFromB64(g(r, "passwordB64")));
                if (!pt.equals(e.decrypt(g(r, "ciphertext")))) {
                    failures.add(r.get("id") + ": decrypt mismatch");
                }
                final StandardPBEStringEncryptor w = new StandardPBEStringEncryptor();
                w.setPassword(GoldenVectorIO.textFromB64(g(r, "wrongPasswordB64")));
                boolean wrongOk;
                try {
                    wrongOk = pt.equals(w.decrypt(g(r, "ciphertext")));
                } catch (final RuntimeException ex) {
                    wrongOk = false;
                }
                if (wrongOk) {
                    failures.add(r.get("id") + ": wrong password decrypted to plaintext");
                }
            } catch (final Throwable t) {
                failures.add(r.get("id") + ": " + describe(t));
            }
        }
        report("pbe string default (random salt)", vs.size(), failures);
    }

    public void testUtilRandomFileHasNoUnknownKinds() throws Exception {
        final List<Map<String, String>> all = load("util-random.tsv");
        final Set<String> kinds = new HashSet<String>();
        for (final Iterator<Map<String, String>> it = all.iterator(); it.hasNext();) {
            kinds.add(it.next().get("kind"));
        }
        assertEquals(new HashSet<String>(Arrays.asList(new String[] {
            "text", "binary", "integer", "decimal", "password", "pbe-string-default"})), kinds);
        assertEquals(94, all.size());
    }

    public void testPbeFileHasNoUnknownEncryptorTypes() throws Exception {
        final List<Map<String, String>> all = load("pbe.tsv");
        assertEquals(1008, all.size());
        assertEquals(210 + 168 + 168 + 210 + 252,
                filter(all, "encryptor", "byte").size() + filter(all, "encryptor", "string").size()
                + filter(all, "encryptor", "biginteger").size() + filter(all, "encryptor", "bigdecimal").size());
    }

}
