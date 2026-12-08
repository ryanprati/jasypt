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
package org.jasypt.digest;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.FailingCryptoProvider;
import org.jasypt.crypto.RecordingCryptoProvider;
import org.jasypt.digest.config.SimpleDigesterConfig;
import org.jasypt.digest.config.SimpleStringDigesterConfig;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307MD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SHAPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SMD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SSHAPasswordEncryptor;


/**
 * Proves that every MessageDigest request of the 2 Standard and 2 Pooled
 * digesters, the util {@link Digester} and the 7 password encryptors goes
 * through the {@link CryptoProvider} SPI, for each way of injecting a
 * provider:
 * <ul>
 *   <li><tt>CryptoProviders.setDefault(...)</tt> (the only route for the
 *       util classes, except {@link ConfigurablePasswordEncryptor}, which
 *       also accepts a config),</li>
 *   <li><tt>setCryptoProvider(...)</tt> on the digester,</li>
 *   <li><tt>SimpleDigesterConfig</tt> / <tt>SimpleStringDigesterConfig</tt>
 *       (both {@link org.jasypt.digest.config.CryptoProviderAwareDigesterConfig})
 *       through <tt>setConfig(...)</tt>.</li>
 * </ul>
 * Each digester requests exactly one MessageDigest per pool member, with
 * the expected algorithm and the default provider reference, and its
 * default salt generator gets its SecureRandom from the same provider
 * (once, shared by the pool); afterwards digest / matches make no request
 * at all. With an instance or config provider the global default is
 * never consulted, and a provider refusing a MessageDigest or SecureRandom
 * request makes the digester fail: it has no other way of obtaining them.
 */
public class DigestersCryptoProviderRoutingTest extends DigesterPolicyTestSupport {

    private static final int POOL_SIZE = 3;
    private static final int STEADY_STATE_ROUND_TRIPS = 3;

    private static final byte[] WRONG_MESSAGE = "This is another message".getBytes();
    private static final String PASSWORD = "jasypt";
    private static final String WRONG_PASSWORD = "jasypT";
    private static final String DEFAULT_PROVIDER_REF = "ProviderRef[default]";

    // Injection routes
    private static final int GLOBAL = 0;
    private static final int SETTER = 1;
    private static final int CONFIG = 2;
    private static final String[] ROUTE_NAMES = { "global default", "setCryptoProvider", "config" };


    /**
     * A digester or password encryptor under test.
     */
    private interface Subject {

        /**
         * Digests a message and checks it (right message matches, wrong
         * message does not); for the util Digester (no matches()), checks
         * that digesting is deterministic.
         */
        void roundTrip();

    }


    /**
     * One digester type under test and the requests it is expected to make.
     */
    private static abstract class Kind {

        final String name;
        final String algorithm;
        final int members;
        final boolean salted;

        Kind(final String name, final String algorithm, final int members, final boolean salted) {
            this.name = name;
            this.algorithm = algorithm;
            this.members = members;
            this.salted = salted;
        }

        /** Util classes can only use the global default provider. */
        boolean supports(final int route) {
            return route == GLOBAL;
        }

        /**
         * Creates a new subject, using the provider through the specified
         * route (for GLOBAL, the caller sets the global default).
         */
        abstract Subject create(int route, CryptoProvider provider);

        public String toString() {
            return this.name;
        }

    }


    /** Standard / Pooled digesters: all three routes. */
    private static abstract class ConfigurableKind extends Kind {

        ConfigurableKind(final String name, final int members) {
            super(name, StandardByteDigester.DEFAULT_ALGORITHM, members, true);
        }

        boolean supports(final int route) {
            return true;
        }

    }


    private static Subject byteSubject(final ByteDigester digester) {
        return new Subject() {
            public void roundTrip() {
                final byte[] digest = digester.digest(MESSAGE);
                assertTrue(digester.matches(MESSAGE, digest));
                assertFalse(digester.matches(WRONG_MESSAGE, digest));
            }
        };
    }


    private static Subject stringSubject(final StringDigester digester) {
        return new Subject() {
            public void roundTrip() {
                final String digest = digester.digest(PASSWORD);
                assertTrue(digester.matches(PASSWORD, digest));
                assertFalse(digester.matches(WRONG_PASSWORD, digest));
            }
        };
    }


    private static Subject passwordSubject(final PasswordEncryptor encryptor) {
        return new Subject() {
            public void roundTrip() {
                final String hash = encryptor.encryptPassword(PASSWORD);
                assertTrue(encryptor.checkPassword(PASSWORD, hash));
                assertFalse(encryptor.checkPassword(WRONG_PASSWORD, hash));
            }
        };
    }


    private static SimpleDigesterConfig byteConfig(final CryptoProvider provider) {
        final SimpleDigesterConfig config = new SimpleDigesterConfig();
        config.setCryptoProvider(provider);
        return config;
    }


    private static SimpleStringDigesterConfig stringConfig(final CryptoProvider provider) {
        final SimpleStringDigesterConfig config = new SimpleStringDigesterConfig();
        config.setCryptoProvider(provider);
        return config;
    }


    private static Kind standardByte() {
        return new ConfigurableKind("StandardByteDigester", 1) {
            Subject create(final int route, final CryptoProvider provider) {
                final StandardByteDigester digester = new StandardByteDigester();
                if (route == SETTER) {
                    digester.setCryptoProvider(provider);
                } else if (route == CONFIG) {
                    digester.setConfig(byteConfig(provider));
                }
                return byteSubject(digester);
            }
        };
    }


    private static Kind standardString() {
        return new ConfigurableKind("StandardStringDigester", 1) {
            Subject create(final int route, final CryptoProvider provider) {
                final StandardStringDigester digester = new StandardStringDigester();
                if (route == SETTER) {
                    digester.setCryptoProvider(provider);
                } else if (route == CONFIG) {
                    digester.setConfig(stringConfig(provider));
                }
                return stringSubject(digester);
            }
        };
    }


    private static Kind pooledByte() {
        return new ConfigurableKind("PooledByteDigester", POOL_SIZE) {
            Subject create(final int route, final CryptoProvider provider) {
                final PooledByteDigester digester = new PooledByteDigester();
                digester.setPoolSize(POOL_SIZE);
                if (route == SETTER) {
                    digester.setCryptoProvider(provider);
                } else if (route == CONFIG) {
                    digester.setConfig(byteConfig(provider));
                }
                return byteSubject(digester);
            }
        };
    }


    private static Kind pooledString() {
        return new ConfigurableKind("PooledStringDigester", POOL_SIZE) {
            Subject create(final int route, final CryptoProvider provider) {
                final PooledStringDigester digester = new PooledStringDigester();
                digester.setPoolSize(POOL_SIZE);
                if (route == SETTER) {
                    digester.setCryptoProvider(provider);
                } else if (route == CONFIG) {
                    digester.setConfig(stringConfig(provider));
                }
                return stringSubject(digester);
            }
        };
    }


    private static Kind utilDigester() {
        return new Kind("Digester", "MD5", 1, false) {
            Subject create(final int route, final CryptoProvider provider) {
                assertEquals(GLOBAL, route);
                final Digester digester = new Digester();
                return new Subject() {
                    public void roundTrip() {
                        final byte[] digest = digester.digest(MESSAGE);
                        assertTrue(Arrays.equals(digest, digester.digest(MESSAGE)));
                        assertFalse(Arrays.equals(digest, digester.digest(WRONG_MESSAGE)));
                    }
                };
            }
        };
    }


    private static Kind basicPassword() {
        return new Kind("BasicPasswordEncryptor", "MD5", 1, true) {
            Subject create(final int route, final CryptoProvider provider) {
                assertEquals(GLOBAL, route);
                return passwordSubject(new BasicPasswordEncryptor());
            }
        };
    }


    private static Kind strongPassword() {
        return new Kind("StrongPasswordEncryptor", "SHA-256", 1, true) {
            Subject create(final int route, final CryptoProvider provider) {
                assertEquals(GLOBAL, route);
                return passwordSubject(new StrongPasswordEncryptor());
            }
        };
    }


    /** ConfigurablePasswordEncryptor also accepts a crypto provider-aware config. */
    private static Kind configurablePassword() {
        return new Kind("ConfigurablePasswordEncryptor", "MD5", 1, true) {
            boolean supports(final int route) {
                return route != SETTER;
            }
            Subject create(final int route, final CryptoProvider provider) {
                assertTrue(supports(route));
                final ConfigurablePasswordEncryptor encryptor = new ConfigurablePasswordEncryptor();
                if (route == CONFIG) {
                    encryptor.setConfig(stringConfig(provider));
                }
                return passwordSubject(encryptor);
            }
        };
    }


    private static Kind rfc2307(final String name, final String algorithm, final boolean salted) {
        return new Kind(name, algorithm, 1, salted) {
            Subject create(final int route, final CryptoProvider provider) {
                assertEquals(GLOBAL, route);
                if (name.equals("RFC2307MD5PasswordEncryptor")) {
                    return passwordSubject(new RFC2307MD5PasswordEncryptor());
                } else if (name.equals("RFC2307SMD5PasswordEncryptor")) {
                    return passwordSubject(new RFC2307SMD5PasswordEncryptor());
                } else if (name.equals("RFC2307SHAPasswordEncryptor")) {
                    return passwordSubject(new RFC2307SHAPasswordEncryptor());
                }
                return passwordSubject(new RFC2307SSHAPasswordEncryptor());
            }
        };
    }


    /**
     * The 12 digester types: 2 Standard, 2 Pooled, util Digester, Basic,
     * Strong, Configurable and 4 RFC2307 password encryptors.
     */
    private static List<Kind> kinds() {
        final List<Kind> kinds = new ArrayList<Kind>();
        kinds.add(standardByte());
        kinds.add(standardString());
        kinds.add(pooledByte());
        kinds.add(pooledString());
        kinds.add(utilDigester());
        kinds.add(basicPassword());
        kinds.add(strongPassword());
        kinds.add(configurablePassword());
        kinds.add(rfc2307("RFC2307MD5PasswordEncryptor", "MD5", false));
        kinds.add(rfc2307("RFC2307SMD5PasswordEncryptor", "MD5", true));
        kinds.add(rfc2307("RFC2307SHAPasswordEncryptor", "SHA-1", false));
        kinds.add(rfc2307("RFC2307SSHAPasswordEncryptor", "SHA-1", true));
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
     * Creates the subject using the provider through the route. For SETTER
     * and CONFIG, the global default is a provider refusing (and recording)
     * everything: it must never be consulted.
     */
    private static Subject inject(final Kind kind, final int route,
            final CryptoProvider provider, final RecordingCryptoProvider forbiddenGlobal) {
        CryptoProviders.setDefault(route == GLOBAL? provider : forbiddenGlobal);
        return kind.create(route, provider);
    }


    private static String label(final Kind kind, final int route) {
        return kind + " (" + ROUTE_NAMES[route] + ")";
    }


    private static String saltRandomAlgorithm() {
        return CryptoPolicy.get(CryptoPolicy.PROFILE_RANDOM_SALT).getSecureRandomAlgorithm();
    }


    private static void assertCalls(final String label, final RecordingCryptoProvider recorder,
            final String method, final int count, final String algorithm, final String providerRef) {
        final List<RecordingCryptoProvider.Call> calls = recorder.getCalls(method);
        assertEquals(label + ": " + method + " " + calls, count, calls.size());
        final Iterator<RecordingCryptoProvider.Call> iter = calls.iterator();
        while (iter.hasNext()) {
            final RecordingCryptoProvider.Call call = iter.next();
            assertEquals(label + ": " + call, algorithm, call.getAlgorithm());
            assertTrue(label + ": " + call, call.toString().endsWith(", " + providerRef + ")"));
        }
    }


    /**
     * Initialization (one round trip per pool member) must obtain one
     * MessageDigest per member and the default salt generator's
     * SecureRandom (once, shared by the pool), all from the recorder.
     * Afterwards, digest and matches make no request at all.
     */
    private static void assertRouting(final Kind kind, final int route,
            final Subject subject, final RecordingCryptoProvider recorder) {

        final String label = label(kind, route);

        // Warm up: round robin over every pool member
        for (int i = 0; i < kind.members; i++) {
            subject.roundTrip();
        }
        assertCalls(label, recorder, RecordingCryptoProvider.GET_MESSAGE_DIGEST,
                kind.members, kind.algorithm, DEFAULT_PROVIDER_REF);
        // The salted digesters' default RandomSaltGenerator gets its
        // SecureRandom from the recorder; unsalted ones need none, but any
        // they obtain must come from the recorder too.
        final int secureRandoms = recorder.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM);
        if (kind.salted) {
            assertEquals(label + ": " + recorder.getCalls(), 1, secureRandoms);
        } else {
            assertTrue(label + ": " + recorder.getCalls(), secureRandoms <= 1);
        }
        assertCalls(label, recorder, RecordingCryptoProvider.GET_SECURE_RANDOM,
                secureRandoms, saltRandomAlgorithm(), "null");
        assertEquals(label + ": unexpected calls " + recorder.getCalls(),
                kind.members + secureRandoms, recorder.getCalls().size());

        // Steady state: no requests
        recorder.clear();
        for (int i = 0; i < STEADY_STATE_ROUND_TRIPS; i++) {
            subject.roundTrip();
        }
        assertEquals(label + ": " + recorder.getCalls(), 0, recorder.getCalls().size());
    }


    private void checkRoute(final int route) {
        final RecordingCryptoProvider forbiddenGlobal =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        final Iterator<Kind> iter = kinds(route).iterator();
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


    public void testKindsCoverEveryDigesterAndPasswordEncryptor() throws Exception {
        assertEquals(12, kinds(GLOBAL).size());
        assertEquals(4, kinds(SETTER).size());
        assertEquals(5, kinds(CONFIG).size());
    }


    public void testGlobalDefaultRoutesEveryDigester() throws Exception {
        checkRoute(GLOBAL);
    }


    public void testSetCryptoProviderRoutesStandardAndPooledDigesters() throws Exception {
        checkRoute(SETTER);
    }


    public void testConfigCryptoProviderRoutesStandardAndPooledDigesters() throws Exception {
        checkRoute(CONFIG);
    }


    /*
     * A provider refusing the request makes the first operation (or the
     * constructor, for the util classes that initialize eagerly) fail with
     * EncryptionInitializationException, after exactly one request: the
     * digester has no other way of obtaining the primitive.
     */
    private void checkRefusedRequest(final String refusedMethod) {
        final RecordingCryptoProvider forbiddenGlobal =
            new RecordingCryptoProvider(FailingCryptoProvider.failingEverything());
        final boolean refusesSecureRandom =
            RecordingCryptoProvider.GET_SECURE_RANDOM.equals(refusedMethod);
        int checked = 0;
        for (int route = GLOBAL; route <= CONFIG; route++) {
            final Iterator<Kind> iter = kinds(route).iterator();
            while (iter.hasNext()) {
                final Kind kind = iter.next();
                if (refusesSecureRandom && !kind.salted) {
                    continue;
                }
                final String label = label(kind, route) + " refusing " + refusedMethod;
                final RecordingCryptoProvider recorder = new RecordingCryptoProvider(
                        new FailingCryptoProvider(new String[] { refusedMethod }));
                try {
                    inject(kind, route, recorder, forbiddenGlobal).roundTrip();
                    fail(label + ": should have failed");
                } catch (final EncryptionInitializationException expected) {
                    // expected
                }
                if (refusesSecureRandom) {
                    assertCalls(label, recorder, refusedMethod, 1, saltRandomAlgorithm(), "null");
                } else {
                    assertCalls(label, recorder, refusedMethod, 1, kind.algorithm,
                            DEFAULT_PROVIDER_REF);
                }
                CryptoProviders.reset();
                checked++;
            }
        }
        assertTrue(checked > 0);
        assertEquals("global default used " + forbiddenGlobal.getCalls(),
                0, forbiddenGlobal.getCalls().size());
    }


    public void testRefusedMessageDigestCannotBeBypassed() throws Exception {
        checkRefusedRequest(RecordingCryptoProvider.GET_MESSAGE_DIGEST);
    }


    public void testRefusedSecureRandomCannotBeBypassed() throws Exception {
        checkRefusedRequest(RecordingCryptoProvider.GET_SECURE_RANDOM);
    }

}
