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
package org.jasypt.registry;

import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import junit.framework.TestCase;

import org.jasypt.crypto.CryptoProvider;
import org.jasypt.crypto.CryptoProviders;
import org.jasypt.crypto.RecordingCryptoProvider;

/**
 * <p>
 * Tests that {@link AlgorithmRegistry} enumerates algorithms through the
 * {@link CryptoProvider} SPI, with the same results as before the refactor.
 * </p>
 *
 * @since 1.9.4
 */
public class AlgorithmRegistryCryptoProviderTest extends TestCase {

    private String savedProviderSysprop;


    protected void setUp() throws Exception {
        super.setUp();
        this.savedProviderSysprop = System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        System.clearProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        CryptoProviders.reset();
    }


    protected void tearDown() throws Exception {
        if (this.savedProviderSysprop == null) {
            System.clearProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        } else {
            System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, this.savedProviderSysprop);
        }
        CryptoProviders.reset();
        super.tearDown();
    }


    /*
     * Pre-refactor computation of getAllDigestAlgorithms()
     */
    private static Set<String> legacyDigestAlgorithms() {
        final List<String> algos = new ArrayList<String>(Security.getAlgorithms("MessageDigest"));
        Collections.sort(algos);
        return new LinkedHashSet<String>(algos);
    }


    /*
     * Pre-refactor computation of getAllPBEAlgorithms()
     */
    private static Set<String> legacyPBEAlgorithms() {
        final List<String> algos = new ArrayList<String>(Security.getAlgorithms("Cipher"));
        Collections.sort(algos);
        final Set<String> pbeAlgos = new LinkedHashSet<String>();
        final Iterator<String> iter = algos.iterator();
        while (iter.hasNext()) {
            final String algo = iter.next();
            if (algo != null && algo.startsWith("PBE")) {
                pbeAlgos.add(algo);
            }
        }
        return pbeAlgos;
    }


    private static List<String> asList(final Set<?> set) {
        final List<String> result = new ArrayList<String>();
        final Iterator<?> iter = set.iterator();
        while (iter.hasNext()) {
            result.add((String) iter.next());
        }
        return result;
    }


    public void testDigestAlgorithmsRouteThroughProvider() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        final Set result = AlgorithmRegistry.getAllDigestAlgorithms();
        assertEquals(1, recording.countCalls(RecordingCryptoProvider.GET_ALGORITHMS));
        assertEquals("MessageDigest",
                recording.getCalls(RecordingCryptoProvider.GET_ALGORITHMS).get(0).getAlgorithm());
        // Same elements, same (sorted) order
        assertEquals(asList(legacyDigestAlgorithms()), asList(result));
        assertTrue(result.contains("MD5"));
        assertTrue(result.contains("SHA-256"));
    }


    public void testPBEAlgorithmsRouteThroughProvider() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        final Set result = AlgorithmRegistry.getAllPBEAlgorithms();
        assertEquals(1, recording.countCalls(RecordingCryptoProvider.GET_ALGORITHMS));
        assertEquals("Cipher",
                recording.getCalls(RecordingCryptoProvider.GET_ALGORITHMS).get(0).getAlgorithm());
        assertEquals(asList(legacyPBEAlgorithms()), asList(result));
        assertTrue(result.contains("PBEWITHMD5ANDDES"));
    }


    public void testDefaultProviderGivesLegacyResults() throws Exception {
        assertEquals(asList(legacyDigestAlgorithms()), asList(AlgorithmRegistry.getAllDigestAlgorithms()));
        assertEquals(asList(legacyPBEAlgorithms()), asList(AlgorithmRegistry.getAllPBEAlgorithms()));
    }


    public void testResultsAreUnmodifiable() throws Exception {
        try {
            AlgorithmRegistry.getAllDigestAlgorithms().add("X");
            fail("UnsupportedOperationException expected");
        } catch (UnsupportedOperationException e) {
            // expected
        }
        try {
            AlgorithmRegistry.getAllPBEAlgorithms().add("X");
            fail("UnsupportedOperationException expected");
        } catch (UnsupportedOperationException e) {
            // expected
        }
    }


    public void testResultsComeFromProvider() throws Exception {
        // A provider with a custom algorithm set: results are sorted and
        // (for PBE) filtered exactly as before
        final Set<String> custom = new TreeSet<String>();
        custom.add("ZZZ");
        custom.add("PBEWITHB");
        custom.add("AES");
        custom.add("PBEWITHA");
        final CryptoProvider provider = new RecordingCryptoProvider() {
            public Set<String> getAlgorithms(final String serviceType) {
                super.getAlgorithms(serviceType);
                return custom;
            }
        };
        CryptoProviders.setDefault(provider);
        assertEquals(java.util.Arrays.asList(new String[] {"AES", "PBEWITHA", "PBEWITHB", "ZZZ"}),
                asList(AlgorithmRegistry.getAllDigestAlgorithms()));
        assertEquals(java.util.Arrays.asList(new String[] {"PBEWITHA", "PBEWITHB"}),
                asList(AlgorithmRegistry.getAllPBEAlgorithms()));
    }

}
