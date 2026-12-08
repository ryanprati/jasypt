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
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.FailingCryptoProvider;
import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.encryption.pbe.config.SimplePBEConfig;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.golden.GoldenVectorFactory;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.text.TextEncryptor;


/**
 * Proves that every Cipher, SecretKeyFactory and PBE parameter spec request
 * of the 4 Standard, 4 Pooled and 12 util PBE encryptors goes through the
 * {@link CryptoProvider} SPI, for each way of injecting a provider:
 * <ul>
 *   <li><tt>CryptoProviders.setDefault(...)</tt> (the only route for the
 *       util encryptors),</li>
 *   <li><tt>setCryptoProvider(...)</tt> on the encryptor,</li>
 *   <li><tt>SimplePBEConfig.setCryptoProvider(...)</tt> through
 *       <tt>setConfig(...)</tt>.</li>
 * </ul>
 * It also checks that nothing bypasses the SPI: lookups and parameter specs
 * happen only at <tt>initialize()</tt> and once per operation respectively,
 * a provider refusing a request makes the encryptor fail, and the parameter
 * spec returned by the provider is the one actually used.
 */
public class PBEEncryptorsCryptoProviderRoutingTest
        extends PBEEncryptorDelegationTestSupport {

    private static final String BASIC_ALGORITHM = "PBEWithMD5AndDES";
    private static final String AES256_ALGORITHM = "PBEWithHMACSHA512AndAES_256";
    private static final String DEFAULT_PROVIDER_REF = "ProviderRef[default]";

    private static final int STEADY_STATE_ROUND_TRIPS = 3;

    // Injection routes
    private static final int GLOBAL = 0;
    private static final int SETTER = 1;
    private static final int CONFIG = 2;
    private static final String[] ROUTE_NAMES = { "global default", "setCryptoProvider", "config" };

    // Message types (index into standards())
    private static final int BYTE = 0;
    private static final int STRING = 1;
    private static final int BIG_INTEGER = 2;
    private static final int BIG_DECIMAL = 3;


    /**
     * One encryptor type under test and the requests it is expected to make.
     */
    private static abstract class Kind {

        final String name;
        final String algorithm;
        final int members;
        final boolean randomIv;
        final int messageType;

        Kind(final String name, final String algorithm, final int members,
                final boolean randomIv, final int messageType) {
            this.name = name;
            this.algorithm = algorithm;
            this.members = members;
            this.randomIv = randomIv;
            this.messageType = messageType;
        }

        /** Util encryptors can only use the global default provider. */
        boolean supports(final int route) {
            return true;
        }

        /**
         * Creates a new encryptor with password {@link #PASSWORD}, using
         * the provider through the specified route (for GLOBAL, the caller
         * sets the global default).
         */
        abstract Subject create(int route, CryptoProvider provider);

        public String toString() {
            return this.name;
        }

    }


    private static Kind configurable(final boolean pool, final int messageType) {
        final Target sample = pool? pooled()[messageType] : standards()[messageType];
        return new Kind(sample.toString(), BASIC_ALGORITHM, pool? POOL_SIZE : 1, false, messageType) {
            Subject create(final int route, final CryptoProvider provider) {
                final Target target = pool? pooled()[messageType] : standards()[messageType];
                if (route == CONFIG) {
                    final SimplePBEConfig config = new SimplePBEConfig();
                    config.setPassword(PASSWORD);
                    config.setCryptoProvider(provider);
                    target.setConfig(config);
                } else {
                    target.setPassword(PASSWORD);
                    if (route == SETTER) {
                        target.setCryptoProvider(provider);
                    }
                }
                return target;
            }
        };
    }


    private static Kind util(final String prefix, final String algorithm,
            final boolean randomIv, final int messageType) {
        final String[] suffixes = {
                "BinaryEncryptor", "TextEncryptor", "IntegerNumberEncryptor", "DecimalNumberEncryptor"
        };
        final String cls = prefix + suffixes[messageType];
        return new Kind(cls, algorithm, 1, randomIv, messageType) {
            boolean supports(final int route) {
                return route == GLOBAL;
            }
            Subject create(final int route, final CryptoProvider provider) {
                assertEquals(GLOBAL, route);
                return utilSubject(cls, messageType);
            }
        };
    }


    private static Subject utilSubject(final String cls, final int messageType) {
        switch (messageType) {
            case BYTE: {
                final BinaryEncryptor e = GoldenVectorFactory.binaryEncryptor(cls, PASSWORD);
                return new Subject(cls) {
                    Object message() { return "A byte message".getBytes(); }
                    Object encrypt(final Object m) { return e.encrypt((byte[]) m); }
                    Object decrypt(final Object m) { return e.decrypt((byte[]) m); }
                };
            }
            case STRING: {
                final TextEncryptor e = GoldenVectorFactory.textEncryptor(cls, PASSWORD);
                return new Subject(cls) {
                    Object message() { return "A string message"; }
                    Object encrypt(final Object m) { return e.encrypt((String) m); }
                    Object decrypt(final Object m) { return e.decrypt((String) m); }
                };
            }
            case BIG_INTEGER: {
                final IntegerNumberEncryptor e = GoldenVectorFactory.integerEncryptor(cls, PASSWORD);
                return new Subject(cls) {
                    Object message() { return new BigInteger("-12345678901234567890"); }
                    Object encrypt(final Object m) { return e.encrypt((BigInteger) m); }
                    Object decrypt(final Object m) { return e.decrypt((BigInteger) m); }
                };
            }
            default: {
                final DecimalNumberEncryptor e = GoldenVectorFactory.decimalEncryptor(cls, PASSWORD);
                return new Subject(cls) {
                    Object message() { return new BigDecimal("-1234567890.0987654321"); }
                    Object encrypt(final Object m) { return e.encrypt((BigDecimal) m); }
                    Object decrypt(final Object m) { return e.decrypt((BigDecimal) m); }
                };
            }
        }
    }


    /**
     * The 20 PBE encryptor types: 4 Standard, 4 Pooled, 12 util.
     */
    private static List<Kind> kinds() {
        final List<Kind> kinds = new ArrayList<Kind>();
        for (int type = BYTE; type <= BIG_DECIMAL; type++) {
            kinds.add(configurable(false, type));
            kinds.add(configurable(true, type));
            kinds.add(util("Basic", BASIC_ALGORITHM, false, type));
            kinds.add(util("Strong", STRONG_ALGORITHM, false, type));
            kinds.add(util("AES256", AES256_ALGORITHM, true, type));
        }
        return kinds;
    }


    private static List<Kind> kinds(final int route) {
        final List<Kind> result = new ArrayList<Kind>();
        final Iterator<Kind> iter = kinds().iterator();
        while (iter.hasNext()) {
            final Kind kind = iter.next();
            if (kind.supports(route)) {
                result.add(kind);
            }
        }
        return result;
    }


    /**
     * Creates the encryptor using the provider through the route. For
     * SETTER and CONFIG, the global default is a provider refusing (and
     * recording) everything: it must never be consulted.
     */
    private static Subject inject(final Kind kind, final int route,
            final CryptoProvider provider, final RecordingCryptoProvider forbiddenGlobal) {
        CryptoProviders.setDefault(route == GLOBAL? provider : forbiddenGlobal);
        return kind.create(route, provider);
    }


    private static String label(final Kind kind, final int route) {
        return kind + " (" + ROUTE_NAMES[route] + ")";
    }


    private static void assertCalls(final String label, final RecordingCryptoProvider recorder,
            final String method, final int count, final String algorithm) {
        final List<RecordingCryptoProvider.Call> calls = recorder.getCalls(method);
        assertEquals(label + ": " + method + " " + calls, count, calls.size());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(label + ": " + call, algorithm, call.getAlgorithm());
            if (algorithm != null) {
                assertTrue(label + ": " + call,
                        call.toString().endsWith(", " + DEFAULT_PROVIDER_REF + ")"));
            }
        }
    }


    /**
     * Initialization (one round trip per pool member) must obtain one
     * SecretKeyFactory and two Ciphers per member, plus the default salt
     * (and IV) generators' SecureRandom, all from the recorder. Afterwards,
     * every encrypt / decrypt makes exactly one createPBEParameterSpec call
     * and nothing else.
     */
    private static void assertRouting(final Kind kind, final int route,
            final Subject subject, final RecordingCryptoProvider recorder) {

        final String label = label(kind, route);

        // Warm up: round robin over every pool member
        for (int i = 0; i < kind.members; i++) {
            assertRoundTrip(subject);
        }
        assertCalls(label, recorder, RecordingCryptoProvider.GET_SECRET_KEY_FACTORY,
                kind.members, kind.algorithm);
        assertCalls(label, recorder, RecordingCryptoProvider.GET_CIPHER,
                2 * kind.members, kind.algorithm);
        assertCalls(label, recorder, RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC,
                2 * kind.members, null);
        // Default RandomSaltGenerator (+ RandomIvGenerator), shared by the pool
        final int secureRandoms = kind.randomIv? 2 : 1;
        assertEquals(label + ": " + recorder.getCalls(), secureRandoms,
                recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
        assertEquals(label + ": unexpected calls " + recorder.getCalls(),
                3 * kind.members + 2 * kind.members + secureRandoms, recorder.getCalls().size());

        // Steady state: one parameter spec per operation, no lookups
        recorder.clear();
        for (int i = 0; i < STEADY_STATE_ROUND_TRIPS; i++) {
            final Object message = subject.message();
            final Object encrypted = subject.encrypt(message);
            assertEquals(label, 2 * i + 1, recorder.getCalls().size());
            assertTrue(label, subject.sameMessage(message, subject.decrypt(encrypted)));
            assertEquals(label, 2 * i + 2, recorder.getCalls().size());
        }
        assertCalls(label, recorder, RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC,
                2 * STEADY_STATE_ROUND_TRIPS, null);
    }


    private void checkRoute(final int route) {
        final List<Kind> kinds = kinds(route);
        final RecordingCryptoProvider forbiddenGlobal =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        final Iterator<Kind> iter = kinds.iterator();
        while (iter.hasNext()) {
            final Kind kind = iter.next();
            final RecordingCryptoProvider recorder = new RecordingCryptoProvider();
            final Subject subject = inject(kind, route, recorder, forbiddenGlobal);
            assertRouting(kind, route, subject, recorder);
            assertEquals(label(kind, route) + ": global default used " + forbiddenGlobal.getCalls(),
                    0, forbiddenGlobal.getCalls().size());
            CryptoProviders.reset();
        }
    }


    public void testKindsCoverEveryPBEEncryptor() throws Exception {
        assertEquals(20, kinds(GLOBAL).size());
        assertEquals(8, kinds(SETTER).size());
        assertEquals(8, kinds(CONFIG).size());
    }


    public void testGlobalDefaultRoutesEveryEncryptor() throws Exception {
        checkRoute(GLOBAL);
    }


    public void testSetCryptoProviderRoutesStandardAndPooledEncryptors() throws Exception {
        checkRoute(SETTER);
    }


    public void testConfigCryptoProviderRoutesStandardAndPooledEncryptors() throws Exception {
        checkRoute(CONFIG);
    }


    /*
     * A provider refusing SecretKeyFactory or Cipher lookups makes the
     * first operation fail with EncryptionInitializationException: the
     * encryptor has no other way of obtaining them.
     */
    private void checkRefusedLookup(final String refusedMethod) {
        final RecordingCryptoProvider forbiddenGlobal =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        for (int route = GLOBAL; route <= CONFIG; route++) {
            final Iterator<Kind> iter = kinds(route).iterator();
            while (iter.hasNext()) {
                final Kind kind = iter.next();
                final String label = label(kind, route) + " refusing " + refusedMethod;
                final RecordingCryptoProvider recorder = new RecordingCryptoProvider(
                        new FailingCryptoProvider(new String[] { refusedMethod }));
                final Subject subject = inject(kind, route, recorder, forbiddenGlobal);
                try {
                    subject.encrypt(subject.message());
                    fail(label + ": encryption should have failed");
                } catch (final EncryptionInitializationException expected) {
                    // expected
                }
                // The lookup sequence stops at the refused request
                assertCalls(label, recorder, RecordingCryptoProvider.GET_SECRET_KEY_FACTORY,
                        1, kind.algorithm);
                assertCalls(label, recorder, RecordingCryptoProvider.GET_CIPHER,
                        RecordingCryptoProvider.GET_CIPHER.equals(refusedMethod)? 1 : 0,
                        kind.algorithm);
                assertCalls(label, recorder, RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC,
                        0, null);
                CryptoProviders.reset();
            }
        }
        assertEquals("global default used " + forbiddenGlobal.getCalls(),
                0, forbiddenGlobal.getCalls().size());
    }


    public void testRefusedSecretKeyFactoryCannotBeBypassed() throws Exception {
        checkRefusedLookup(RecordingCryptoProvider.GET_SECRET_KEY_FACTORY);
    }


    public void testRefusedCipherCannotBeBypassed() throws Exception {
        checkRefusedLookup(RecordingCryptoProvider.GET_CIPHER);
    }


    /*
     * A provider refusing createPBEParameterSpec lets the encryptor
     * initialize, but makes every encryption and decryption fail.
     */
    public void testRefusedParameterSpecCannotBeBypassed() throws Exception {
        final RecordingCryptoProvider forbiddenGlobal =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        for (int route = GLOBAL; route <= CONFIG; route++) {
            final Iterator<Kind> iter = kinds(route).iterator();
            while (iter.hasNext()) {
                final Kind kind = iter.next();
                final String label = label(kind, route);

                // Valid ciphertext, produced with the plain JCA provider
                final Subject plain = kind.create(route == GLOBAL? GLOBAL : SETTER, null);
                final Object message = plain.message();
                final Object encrypted = plain.encrypt(message);

                final RecordingCryptoProvider recorder = new RecordingCryptoProvider(
                        new FailingCryptoProvider(new String[] {
                                RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC }));
                final Subject subject = inject(kind, route, recorder, forbiddenGlobal);
                for (int i = 0; i < kind.members; i++) {
                    try {
                        subject.encrypt(message);
                        fail(label + ": encryption should have failed");
                    } catch (final EncryptionOperationNotPossibleException expected) {
                        // expected
                    }
                    try {
                        subject.decrypt(encrypted);
                        fail(label + ": decryption should have failed");
                    } catch (final EncryptionOperationNotPossibleException expected) {
                        // expected
                    }
                }
                assertCalls(label, recorder, RecordingCryptoProvider.CREATE_PBE_PARAMETER_SPEC,
                        2 * kind.members, null);
                CryptoProviders.reset();
            }
        }
        assertEquals("global default used " + forbiddenGlobal.getCalls(),
                0, forbiddenGlobal.getCalls().size());
    }


    /**
     * JCA provider building every parameter spec with 1 iteration, whatever
     * the encryptor asks for.
     */
    private static final class OneIterationCryptoProvider extends JcaCryptoProvider {

        public AlgorithmParameterSpec createPBEParameterSpec(
                final byte[] salt, final int iterations, final byte[] ivOrNull) {
            return super.createPBEParameterSpec(salt, 1, ivOrNull);
        }

    }


    /*
     * The parameter spec returned by the provider is the one used: output
     * produced through a provider forcing 1 iteration decrypts with a plain
     * Standard encryptor configured with 1 iteration (a positive check, so
     * it cannot pass by chance).
     */
    public void testParameterSpecFromProviderIsUsed() throws Exception {
        for (int route = GLOBAL; route <= CONFIG; route++) {
            final Iterator<Kind> iter = kinds(route).iterator();
            while (iter.hasNext()) {
                final Kind kind = iter.next();
                final String label = label(kind, route);
                final Subject subject = inject(kind, route, new OneIterationCryptoProvider(), null);
                final Object message = subject.message();
                final Object encrypted = subject.encrypt(message);
                CryptoProviders.reset();

                final SimplePBEConfig config = new SimplePBEConfig();
                config.setPassword(PASSWORD);
                config.setAlgorithm(kind.algorithm);
                config.setKeyObtentionIterations(Integer.valueOf(1));
                if (kind.randomIv) {
                    config.setIvGenerator(new RandomIvGenerator());
                }
                config.setCryptoProvider(new JcaCryptoProvider());
                final Target oneIteration = standards()[kind.messageType];
                oneIteration.setConfig(config);
                assertTrue(label, oneIteration.sameMessage(message, oneIteration.decrypt(encrypted)));
            }
        }
    }

}
