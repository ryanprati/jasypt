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
package org.jasypt.springsecurity3.authentication.encoding;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import junit.framework.TestCase;

import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.util.text.BasicTextEncryptor;

/**
 * Shows that the default fallbacks of the Spring Security 3.x password encoders
 * (<tt>new BasicTextEncryptor()</tt> in <tt>PBEPasswordEncoder</tt> and
 * <tt>new BasicPasswordEncryptor()</tt> in <tt>PasswordEncoder</tt>, in every
 * package of this module) follow the <tt>pbe.basic</tt> and
 * <tt>password.basic</tt> CryptoPolicy profiles, so that a system property
 * override changes the fallback algorithm without any code change.
 * <p>
 * The fallback <tt>BasicTextEncryptor</tt> is created without a password, so
 * it cannot encrypt as it is (see
 * {@link #testPbeFallbackWithoutPasswordCannotEncode()}). The PBE tests let
 * the encoder create its fallback through its own lazy initialization
 * (<tt>checkInitialization()</tt>, called by reflection), give that fallback
 * a password and then encode through the encoder's public API.
 */
public class FallbackEncryptorProfileTest extends TestCase {

    private static final String PBE_BASIC_ALGORITHM = "jasypt.crypto.pbe.basic.algorithm";
    private static final String PASSWORD_BASIC_ALGORITHM = "jasypt.crypto.password.basic.algorithm";

    // Every key of both profiles: cleared in setUp so that the JVM running
    // the tests cannot influence the baseline, restored in tearDown.
    private static final String[] PROFILE_KEYS = {
        "algorithm", "iterations", "saltSizeBytes", "ivGenerator",
        "ivSizeBytes", "secureRandomAlgorithm", "legacy", "outputType"
    };
    private static final String[] PROFILES = { "pbe.basic", "password.basic" };

    private static final String FALLBACK_PASSWORD = "fallback-encryptor-password";
    private static final String RAW_PASSWORD = "user password";

    private final Map<String, String> originalProperties = new HashMap<String, String>();


    protected void setUp() throws Exception {
        super.setUp();
        for (int i = 0; i < PROFILES.length; i++) {
            for (int j = 0; j < PROFILE_KEYS.length; j++) {
                final String name = "jasypt.crypto." + PROFILES[i] + "." + PROFILE_KEYS[j];
                this.originalProperties.put(name, System.getProperty(name));
                System.clearProperty(name);
            }
        }
        CryptoPolicy.reset();
    }


    protected void tearDown() throws Exception {
        final Iterator<Map.Entry<String, String>> entries =
            this.originalProperties.entrySet().iterator();
        while (entries.hasNext()) {
            final Map.Entry<String, String> entry = entries.next();
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        this.originalProperties.clear();
        CryptoPolicy.reset();
        super.tearDown();
    }


    private static org.springframework.security.authentication.encoding.PasswordEncoder[] newPbeEncoders() {
        return new org.springframework.security.authentication.encoding.PasswordEncoder[] {
            new org.jasypt.springsecurity3.authentication.encoding.PBEPasswordEncoder(),
            new org.jasypt.spring.security3.PBEPasswordEncoder()
        };
    }


    private static org.springframework.security.authentication.encoding.PasswordEncoder[] newPasswordEncoders() {
        return new org.springframework.security.authentication.encoding.PasswordEncoder[] {
            new org.jasypt.springsecurity3.authentication.encoding.PasswordEncoder(),
            new org.jasypt.spring.security3.PasswordEncoder()
        };
    }


    private static String encode(final org.springframework.security.authentication.encoding.PasswordEncoder encoder, final String rawPassword) {
        return encoder.encodePassword(rawPassword, null);
    }


    private static boolean isValid(final org.springframework.security.authentication.encoding.PasswordEncoder encoder, 
            final String encodedPassword, final String rawPassword) {
        return encoder.isPasswordValid(encodedPassword, rawPassword, null);
    }


    /*
     * Makes the encoder create its fallback BasicTextEncryptor through its own
     * lazy initialization, and gives it a password.
     */
    private static void initializePbeFallback(final org.springframework.security.authentication.encoding.PasswordEncoder encoder) throws Exception {
        final Method checkInitialization = 
            encoder.getClass().getDeclaredMethod("checkInitialization", new Class[0]);
        checkInitialization.setAccessible(true);
        checkInitialization.invoke(encoder, new Object[0]);
        final Field textEncryptorField = encoder.getClass().getDeclaredField("textEncryptor");
        textEncryptorField.setAccessible(true);
        final Object fallback = textEncryptorField.get(encoder);
        assertTrue(encoder.getClass().getName(), fallback instanceof BasicTextEncryptor);
        ((BasicTextEncryptor) fallback).setPassword(FALLBACK_PASSWORD);
    }


    private static boolean decryptsWith(final String algorithm, final String encodedPassword) {
        final StandardPBEStringEncryptor encryptor = new StandardPBEStringEncryptor();
        encryptor.setAlgorithm(algorithm);
        encryptor.setKeyObtentionIterations(1000);
        encryptor.setPassword(FALLBACK_PASSWORD);
        try {
            return RAW_PASSWORD.equals(encryptor.decrypt(encodedPassword));
        } catch (final EncryptionOperationNotPossibleException e) {
            return false;
        }
    }


    private static boolean matchesWith(final String algorithm, final String encodedPassword) {
        final StandardStringDigester digester = new StandardStringDigester();
        digester.setAlgorithm(algorithm);
        digester.setIterations(1000);
        digester.setSaltSizeBytes(8);
        digester.setStringOutputType("base64");
        try {
            return digester.matches(RAW_PASSWORD, encodedPassword);
        } catch (final EncryptionOperationNotPossibleException e) {
            // thrown when the digest length does not fit the algorithm
            return false;
        }
    }


    private static int decodedLength(final String encodedPassword) throws Exception {
        return Base64.decodeBase64(encodedPassword.getBytes("US-ASCII")).length;
    }


    public void testPbeFallbackWithoutPasswordCannotEncode() throws Exception {
        final org.springframework.security.authentication.encoding.PasswordEncoder[] encoders = newPbeEncoders();
        for (int i = 0; i < encoders.length; i++) {
            try {
                encode(encoders[i], RAW_PASSWORD);
                fail(encoders[i].getClass().getName() + ": fallback encrypted without a password");
            } catch (final EncryptionInitializationException e) {
                // expected: the fallback BasicTextEncryptor has no password
            }
        }
    }


    public void testPbeFallbackFollowsBuiltInPbeBasicProfile() throws Exception {
        final org.springframework.security.authentication.encoding.PasswordEncoder[] encoders = newPbeEncoders();
        for (int i = 0; i < encoders.length; i++) {
            final String name = encoders[i].getClass().getName();
            initializePbeFallback(encoders[i]);
            final String encoded = encode(encoders[i], RAW_PASSWORD);
            assertTrue(name, isValid(encoders[i], encoded, RAW_PASSWORD));
            assertTrue(name, decryptsWith("PBEWithMD5AndDES", encoded));
            assertFalse(name, decryptsWith("PBEWithMD5AndTripleDES", encoded));
        }
    }


    public void testPbeFallbackFollowsPbeBasicAlgorithmOverride() throws Exception {
        // Set before the encoders create (and first use) their fallback
        System.setProperty(PBE_BASIC_ALGORITHM, "PBEWithMD5AndTripleDES");
        final org.springframework.security.authentication.encoding.PasswordEncoder[] encoders = newPbeEncoders();
        for (int i = 0; i < encoders.length; i++) {
            final String name = encoders[i].getClass().getName();
            initializePbeFallback(encoders[i]);
            final String encoded = encode(encoders[i], RAW_PASSWORD);
            assertTrue(name, isValid(encoders[i], encoded, RAW_PASSWORD));
            assertTrue(name, decryptsWith("PBEWithMD5AndTripleDES", encoded));
            assertFalse(name, decryptsWith("PBEWithMD5AndDES", encoded));
        }
    }


    public void testPasswordFallbackFollowsBuiltInPasswordBasicProfile() throws Exception {
        final org.springframework.security.authentication.encoding.PasswordEncoder[] encoders = newPasswordEncoders();
        for (int i = 0; i < encoders.length; i++) {
            final String name = encoders[i].getClass().getName();
            final String encoded = encode(encoders[i], RAW_PASSWORD);
            assertTrue(name, isValid(encoders[i], encoded, RAW_PASSWORD));
            assertTrue(name, matchesWith("MD5", encoded));
            assertFalse(name, matchesWith("SHA-256", encoded));
            assertEquals(name, 8 + 16, decodedLength(encoded));
        }
    }


    public void testPasswordFallbackFollowsPasswordBasicAlgorithmOverride() throws Exception {
        // Set before the encoders create their fallback (on first use; 
        // BasicPasswordEncryptor resolves its profile in its constructor)
        System.setProperty(PASSWORD_BASIC_ALGORITHM, "SHA-256");
        final org.springframework.security.authentication.encoding.PasswordEncoder[] encoders = newPasswordEncoders();
        for (int i = 0; i < encoders.length; i++) {
            final String name = encoders[i].getClass().getName();
            final String encoded = encode(encoders[i], RAW_PASSWORD);
            assertTrue(name, isValid(encoders[i], encoded, RAW_PASSWORD));
            assertTrue(name, matchesWith("SHA-256", encoded));
            assertFalse(name, matchesWith("MD5", encoded));
            assertEquals(name, 8 + 32, decodedLength(encoded));
        }
    }

}
