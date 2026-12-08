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

import java.security.Provider;
import java.security.Security;
import java.util.Map;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.StringFixedIvGenerator;
import org.jasypt.salt.FixedStringSaltGenerator;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.util.binary.AES256BinaryEncryptor;
import org.jasypt.util.binary.BasicBinaryEncryptor;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.binary.StrongBinaryEncryptor;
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
 * Builds configured jasypt objects from the parameters recorded in a golden
 * vector record. Shared by {@link GoldenVectorGenerator} and
 * {@link GoldenVectorCompatibilityTest} so that both configure objects in
 * exactly the same way.
 */
public final class GoldenVectorFactory {

    public static final String BC_PROVIDER_NAME = "BC";

    private GoldenVectorFactory() {
        super();
    }

    /* ---------------------------------------------------------------- */
    /* Salt / IV                                                        */
    /* ---------------------------------------------------------------- */

    /**
     * fixedMode=hidden: FixedStringSaltGenerator (plain salt NOT included).
     * fixedMode=included: IncludedFixedSaltIvGenerator (plain salt included).
     */
    static SaltGenerator saltGenerator(final Map<String, String> r) {
        final String mode = GoldenVectorIO.get(r, "fixedMode");
        final String salt = GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "saltB64"));
        if ("hidden".equals(mode)) {
            final FixedStringSaltGenerator g = new FixedStringSaltGenerator();
            g.setSalt(salt);
            return g;
        }
        if ("included".equals(mode)) {
            return new IncludedFixedSaltIvGenerator(GoldenVectorIO.utf8(salt));
        }
        throw new IllegalStateException("Unknown fixedMode " + mode + " in " + r.get("id"));
    }

    /** Returns null when the vector has iv=none. */
    static IvGenerator ivGenerator(final Map<String, String> r) {
        final String ivB64 = GoldenVectorIO.get(r, "ivB64");
        if ("none".equals(ivB64)) {
            return null;
        }
        final String iv = GoldenVectorIO.textFromB64(ivB64);
        final String mode = GoldenVectorIO.get(r, "fixedMode");
        if ("hidden".equals(mode)) {
            return new StringFixedIvGenerator(iv);
        }
        return new IncludedFixedSaltIvGenerator(GoldenVectorIO.utf8(iv));
    }

    /* ---------------------------------------------------------------- */
    /* Providers                                                        */
    /* ---------------------------------------------------------------- */

    public static void ensureBouncyCastleRegistered() {
        if (Security.getProvider(BC_PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** provider=default | object:BC | name:BC. Returns null for default/name. */
    static Provider providerObject(final Map<String, String> r) {
        final String p = GoldenVectorIO.get(r, "provider");
        if ("object:BC".equals(p)) {
            return new BouncyCastleProvider();
        }
        return null;
    }

    static String providerName(final Map<String, String> r) {
        final String p = GoldenVectorIO.get(r, "provider");
        if ("name:BC".equals(p)) {
            ensureBouncyCastleRegistered();
            return BC_PROVIDER_NAME;
        }
        if ("default".equals(p) || "object:BC".equals(p)) {
            return null;
        }
        throw new IllegalStateException("Unknown provider " + p + " in " + r.get("id"));
    }

    /* ---------------------------------------------------------------- */
    /* PBE                                                              */
    /* ---------------------------------------------------------------- */

    public static StandardPBEByteEncryptor pbeByte(final Map<String, String> r) {
        final StandardPBEByteEncryptor e = new StandardPBEByteEncryptor();
        e.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        e.setPassword(GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "passwordB64")));
        e.setKeyObtentionIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        e.setSaltGenerator(saltGenerator(r));
        final IvGenerator iv = ivGenerator(r);
        if (iv != null) {
            e.setIvGenerator(iv);
        }
        final Provider po = providerObject(r);
        if (po != null) {
            e.setProvider(po);
        }
        final String pn = providerName(r);
        if (pn != null) {
            e.setProviderName(pn);
        }
        return e;
    }

    public static StandardPBEStringEncryptor pbeString(final Map<String, String> r) {
        final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        e.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        e.setPassword(GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "passwordB64")));
        e.setKeyObtentionIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        e.setSaltGenerator(saltGenerator(r));
        final IvGenerator iv = ivGenerator(r);
        if (iv != null) {
            e.setIvGenerator(iv);
        }
        final Provider po = providerObject(r);
        if (po != null) {
            e.setProvider(po);
        }
        final String pn = providerName(r);
        if (pn != null) {
            e.setProviderName(pn);
        }
        e.setStringOutputType(GoldenVectorIO.get(r, "outputType"));
        return e;
    }

    public static StandardPBEBigIntegerEncryptor pbeBigInteger(final Map<String, String> r) {
        final StandardPBEBigIntegerEncryptor e = new StandardPBEBigIntegerEncryptor();
        e.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        e.setPassword(GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "passwordB64")));
        e.setKeyObtentionIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        e.setSaltGenerator(saltGenerator(r));
        final IvGenerator iv = ivGenerator(r);
        if (iv != null) {
            e.setIvGenerator(iv);
        }
        final Provider po = providerObject(r);
        if (po != null) {
            e.setProvider(po);
        }
        final String pn = providerName(r);
        if (pn != null) {
            e.setProviderName(pn);
        }
        return e;
    }

    public static StandardPBEBigDecimalEncryptor pbeBigDecimal(final Map<String, String> r) {
        final StandardPBEBigDecimalEncryptor e = new StandardPBEBigDecimalEncryptor();
        e.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        e.setPassword(GoldenVectorIO.textFromB64(GoldenVectorIO.get(r, "passwordB64")));
        e.setKeyObtentionIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        e.setSaltGenerator(saltGenerator(r));
        final IvGenerator iv = ivGenerator(r);
        if (iv != null) {
            e.setIvGenerator(iv);
        }
        final Provider po = providerObject(r);
        if (po != null) {
            e.setProvider(po);
        }
        final String pn = providerName(r);
        if (pn != null) {
            e.setProviderName(pn);
        }
        return e;
    }

    /* ---------------------------------------------------------------- */
    /* Digesters                                                        */
    /* ---------------------------------------------------------------- */

    public static StandardStringDigester stringDigester(final Map<String, String> r) {
        final StandardStringDigester d = new StandardStringDigester();
        d.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        d.setIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        d.setSaltSizeBytes(Integer.parseInt(GoldenVectorIO.get(r, "saltSize")));
        d.setSaltGenerator(saltGenerator(r));
        d.setInvertPositionOfSaltInMessageBeforeDigesting(
                Boolean.valueOf(GoldenVectorIO.get(r, "invertMsg")).booleanValue());
        d.setInvertPositionOfPlainSaltInEncryptionResults(
                Boolean.valueOf(GoldenVectorIO.get(r, "invertResult")).booleanValue());
        d.setStringOutputType(GoldenVectorIO.get(r, "outputType"));
        return d;
    }

    public static StandardByteDigester byteDigester(final Map<String, String> r) {
        final StandardByteDigester d = new StandardByteDigester();
        d.setAlgorithm(GoldenVectorIO.get(r, "algorithm"));
        d.setIterations(Integer.parseInt(GoldenVectorIO.get(r, "iterations")));
        d.setSaltSizeBytes(Integer.parseInt(GoldenVectorIO.get(r, "saltSize")));
        d.setSaltGenerator(saltGenerator(r));
        d.setInvertPositionOfSaltInMessageBeforeDigesting(
                Boolean.valueOf(GoldenVectorIO.get(r, "invertMsg")).booleanValue());
        d.setInvertPositionOfPlainSaltInEncryptionResults(
                Boolean.valueOf(GoldenVectorIO.get(r, "invertResult")).booleanValue());
        return d;
    }

    /* ---------------------------------------------------------------- */
    /* Util classes (default constructors)                              */
    /* ---------------------------------------------------------------- */

    public static TextEncryptor textEncryptor(final String cls, final String password) {
        if ("BasicTextEncryptor".equals(cls)) {
            final BasicTextEncryptor e = new BasicTextEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("StrongTextEncryptor".equals(cls)) {
            final StrongTextEncryptor e = new StrongTextEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("AES256TextEncryptor".equals(cls)) {
            final AES256TextEncryptor e = new AES256TextEncryptor();
            e.setPassword(password);
            return e;
        }
        throw new IllegalStateException("Unknown text encryptor " + cls);
    }

    public static BinaryEncryptor binaryEncryptor(final String cls, final String password) {
        if ("BasicBinaryEncryptor".equals(cls)) {
            final BasicBinaryEncryptor e = new BasicBinaryEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("StrongBinaryEncryptor".equals(cls)) {
            final StrongBinaryEncryptor e = new StrongBinaryEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("AES256BinaryEncryptor".equals(cls)) {
            final AES256BinaryEncryptor e = new AES256BinaryEncryptor();
            e.setPassword(password);
            return e;
        }
        throw new IllegalStateException("Unknown binary encryptor " + cls);
    }

    public static IntegerNumberEncryptor integerEncryptor(final String cls, final String password) {
        if ("BasicIntegerNumberEncryptor".equals(cls)) {
            final BasicIntegerNumberEncryptor e = new BasicIntegerNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("StrongIntegerNumberEncryptor".equals(cls)) {
            final StrongIntegerNumberEncryptor e = new StrongIntegerNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("AES256IntegerNumberEncryptor".equals(cls)) {
            final AES256IntegerNumberEncryptor e = new AES256IntegerNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        throw new IllegalStateException("Unknown integer encryptor " + cls);
    }

    public static DecimalNumberEncryptor decimalEncryptor(final String cls, final String password) {
        if ("BasicDecimalNumberEncryptor".equals(cls)) {
            final BasicDecimalNumberEncryptor e = new BasicDecimalNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("StrongDecimalNumberEncryptor".equals(cls)) {
            final StrongDecimalNumberEncryptor e = new StrongDecimalNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        if ("AES256DecimalNumberEncryptor".equals(cls)) {
            final AES256DecimalNumberEncryptor e = new AES256DecimalNumberEncryptor();
            e.setPassword(password);
            return e;
        }
        throw new IllegalStateException("Unknown decimal encryptor " + cls);
    }

    /**
     * Password encryptor variants. Names:
     * BasicPasswordEncryptor, StrongPasswordEncryptor,
     * ConfigurablePasswordEncryptor (default config),
     * ConfigurablePasswordEncryptor:SHA-1,
     * ConfigurablePasswordEncryptor:plainDigest,
     * ConfigurablePasswordEncryptor:SHA-256:hexadecimal,
     * RFC2307MD5PasswordEncryptor, RFC2307SMD5PasswordEncryptor,
     * RFC2307SHAPasswordEncryptor, RFC2307SSHAPasswordEncryptor.
     */
    public static PasswordEncryptor passwordEncryptor(final String variant) {
        if ("BasicPasswordEncryptor".equals(variant)) {
            return new BasicPasswordEncryptor();
        }
        if ("StrongPasswordEncryptor".equals(variant)) {
            return new StrongPasswordEncryptor();
        }
        if ("ConfigurablePasswordEncryptor".equals(variant)) {
            return new ConfigurablePasswordEncryptor();
        }
        if ("ConfigurablePasswordEncryptor:SHA-1".equals(variant)) {
            final ConfigurablePasswordEncryptor e = new ConfigurablePasswordEncryptor();
            e.setAlgorithm("SHA-1");
            return e;
        }
        if ("ConfigurablePasswordEncryptor:plainDigest".equals(variant)) {
            final ConfigurablePasswordEncryptor e = new ConfigurablePasswordEncryptor();
            e.setPlainDigest(true);
            return e;
        }
        if ("ConfigurablePasswordEncryptor:SHA-256:hexadecimal".equals(variant)) {
            final ConfigurablePasswordEncryptor e = new ConfigurablePasswordEncryptor();
            e.setAlgorithm("SHA-256");
            e.setStringOutputType("hexadecimal");
            return e;
        }
        if ("RFC2307MD5PasswordEncryptor".equals(variant)) {
            return new RFC2307MD5PasswordEncryptor();
        }
        if ("RFC2307SMD5PasswordEncryptor".equals(variant)) {
            return new RFC2307SMD5PasswordEncryptor();
        }
        if ("RFC2307SHAPasswordEncryptor".equals(variant)) {
            return new RFC2307SHAPasswordEncryptor();
        }
        if ("RFC2307SSHAPasswordEncryptor".equals(variant)) {
            return new RFC2307SSHAPasswordEncryptor();
        }
        throw new IllegalStateException("Unknown password encryptor " + variant);
    }

}
