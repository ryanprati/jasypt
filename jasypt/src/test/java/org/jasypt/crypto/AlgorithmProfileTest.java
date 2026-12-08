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

import java.util.ArrayList;
import java.util.List;

import junit.framework.TestCase;


public class AlgorithmProfileTest extends TestCase {


    private static AlgorithmProfile sample() {
        final List<AlgorithmProfile.LegacyAlgorithm> legacy = new ArrayList<AlgorithmProfile.LegacyAlgorithm>();
        legacy.add(new AlgorithmProfile.LegacyAlgorithm("PBEWithMD5AndDES", Integer.valueOf(1000)));
        legacy.add(new AlgorithmProfile.LegacyAlgorithm("PBEWithMD5AndTripleDES", null));
        return AlgorithmProfile.builder("pbe.test")
                .algorithm("PBEWithHMACSHA512AndAES_256")
                .iterations(2000)
                .saltSizeBytes(16)
                .ivGenerator(AlgorithmProfile.IV_GENERATOR_RANDOM)
                .ivSizeBytes(16)
                .secureRandomAlgorithm("SHA1PRNG")
                .legacyAlgorithms(legacy)
                .outputType(AlgorithmProfile.OUTPUT_TYPE_HEXADECIMAL)
                .formatBound(false)
                .build();
    }


    public void testConstants() {
        assertEquals("none", AlgorithmProfile.IV_GENERATOR_NONE);
        assertEquals("random", AlgorithmProfile.IV_GENERATOR_RANDOM);
        assertEquals(org.jasypt.commons.CommonUtils.STRING_OUTPUT_TYPE_BASE64, AlgorithmProfile.OUTPUT_TYPE_BASE64);
        assertEquals(org.jasypt.commons.CommonUtils.STRING_OUTPUT_TYPE_HEXADECIMAL, AlgorithmProfile.OUTPUT_TYPE_HEXADECIMAL);
    }


    public void testNeutralValues() {
        final AlgorithmProfile profile = AlgorithmProfile.builder("x").build();
        assertEquals("x", profile.getName());
        assertNull(profile.getAlgorithm());
        assertEquals(0, profile.getIterations());
        assertEquals(0, profile.getSaltSizeBytes());
        assertEquals(AlgorithmProfile.IV_GENERATOR_NONE, profile.getIvGenerator());
        assertEquals(0, profile.getIvSizeBytes());
        assertNull(profile.getSecureRandomAlgorithm());
        assertNotNull(profile.getLegacyAlgorithms());
        assertTrue(profile.getLegacyAlgorithms().isEmpty());
        assertNull(profile.getOutputType());
        assertFalse(profile.isFormatBound());
    }


    public void testAccessors() {
        final AlgorithmProfile profile = sample();
        assertEquals("pbe.test", profile.getName());
        assertEquals("PBEWithHMACSHA512AndAES_256", profile.getAlgorithm());
        assertEquals(2000, profile.getIterations());
        assertEquals(16, profile.getSaltSizeBytes());
        assertEquals("random", profile.getIvGenerator());
        assertEquals(16, profile.getIvSizeBytes());
        assertEquals("SHA1PRNG", profile.getSecureRandomAlgorithm());
        assertEquals(2, profile.getLegacyAlgorithms().size());
        assertEquals("PBEWithMD5AndDES", profile.getLegacyAlgorithms().get(0).getAlgorithm());
        assertEquals(Integer.valueOf(1000), profile.getLegacyAlgorithms().get(0).getIterations());
        assertTrue(profile.getLegacyAlgorithms().get(0).hasIterations());
        assertFalse(profile.getLegacyAlgorithms().get(1).hasIterations());
        assertNull(profile.getLegacyAlgorithms().get(1).getIterations());
        assertEquals("hexadecimal", profile.getOutputType());
        assertFalse(profile.isFormatBound());
    }


    public void testLegacyListIsImmutableAndCopied() {
        final List<AlgorithmProfile.LegacyAlgorithm> legacy = new ArrayList<AlgorithmProfile.LegacyAlgorithm>();
        legacy.add(new AlgorithmProfile.LegacyAlgorithm("MD5", null));
        final AlgorithmProfile profile = AlgorithmProfile.builder("x").legacyAlgorithms(legacy).build();
        legacy.add(new AlgorithmProfile.LegacyAlgorithm("SHA-1", null));
        assertEquals(1, profile.getLegacyAlgorithms().size());
        try {
            profile.getLegacyAlgorithms().add(new AlgorithmProfile.LegacyAlgorithm("SHA-1", null));
            fail("UnsupportedOperationException expected");
        } catch (UnsupportedOperationException e) {
            // expected
        }
        try {
            AlgorithmProfile.builder("x").build().getLegacyAlgorithms().add(
                    new AlgorithmProfile.LegacyAlgorithm("SHA-1", null));
            fail("UnsupportedOperationException expected");
        } catch (UnsupportedOperationException e) {
            // expected
        }
    }


    public void testNullLegacyEntryRejected() {
        final List<AlgorithmProfile.LegacyAlgorithm> legacy = new ArrayList<AlgorithmProfile.LegacyAlgorithm>();
        legacy.add(null);
        try {
            AlgorithmProfile.builder("x").legacyAlgorithms(legacy);
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            new AlgorithmProfile.LegacyAlgorithm(null, null);
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }


    public void testNullNameRejected() {
        try {
            AlgorithmProfile.builder(null);
            fail("IllegalArgumentException expected");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }


    public void testToBuilderRoundTrip() {
        final AlgorithmProfile profile = sample();
        final AlgorithmProfile copy = profile.toBuilder().build();
        assertNotSame(profile, copy);
        assertEquals(profile, copy);
        assertEquals(profile.hashCode(), copy.hashCode());
        assertEquals(profile.toString(), copy.toString());
    }


    public void testEqualsDetectsEveryField() {
        final AlgorithmProfile profile = sample();
        final AlgorithmProfile[] different = {
            AlgorithmProfile.builder("other").build(),
            profile.toBuilder().algorithm("MD5").build(),
            profile.toBuilder().algorithm(null).build(),
            profile.toBuilder().iterations(1).build(),
            profile.toBuilder().saltSizeBytes(8).build(),
            profile.toBuilder().ivGenerator(AlgorithmProfile.IV_GENERATOR_NONE).build(),
            profile.toBuilder().ivSizeBytes(8).build(),
            profile.toBuilder().secureRandomAlgorithm("NativePRNG").build(),
            profile.toBuilder().legacyAlgorithms(null).build(),
            profile.toBuilder().outputType(AlgorithmProfile.OUTPUT_TYPE_BASE64).build(),
            profile.toBuilder().formatBound(true).build()
        };
        for (int i = 0; i < different.length; i++) {
            assertFalse("Index " + i, profile.equals(different[i]));
            assertFalse("Index " + i, different[i].equals(profile));
        }
        assertFalse(profile.equals(null));
        assertFalse(profile.equals("pbe.test"));
    }


    public void testToString() {
        final String str = sample().toString();
        assertTrue(str, str.indexOf("name=pbe.test") >= 0);
        assertTrue(str, str.indexOf("algorithm=PBEWithHMACSHA512AndAES_256") >= 0);
        assertTrue(str, str.indexOf("legacy=[PBEWithMD5AndDES:1000, PBEWithMD5AndTripleDES]") >= 0);
    }


    public void testLegacyAlgorithmValue() {
        final AlgorithmProfile.LegacyAlgorithm a1 = new AlgorithmProfile.LegacyAlgorithm("A", Integer.valueOf(5));
        final AlgorithmProfile.LegacyAlgorithm a2 = new AlgorithmProfile.LegacyAlgorithm("A", Integer.valueOf(5));
        final AlgorithmProfile.LegacyAlgorithm a3 = new AlgorithmProfile.LegacyAlgorithm("A", null);
        final AlgorithmProfile.LegacyAlgorithm b = new AlgorithmProfile.LegacyAlgorithm("B", Integer.valueOf(5));
        assertEquals(a1, a2);
        assertEquals(a1.hashCode(), a2.hashCode());
        assertFalse(a1.equals(a3));
        assertFalse(a3.equals(a1));
        assertFalse(a1.equals(b));
        assertEquals("A:5", a1.toString());
        assertEquals("A", a3.toString());
    }

}
