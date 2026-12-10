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

import java.security.Provider;

import junit.framework.TestCase;

import org.bouncycastle.jce.provider.BouncyCastleProvider;


public class ProviderRefTest extends TestCase {


    public void testDefaultIsSingleton() {
        final ProviderRef ref = ProviderRef.defaultProvider();
        assertSame(ref, ProviderRef.defaultProvider());
        assertTrue(ref.isDefault());
        assertFalse(ref.isProviderObject());
        assertFalse(ref.isProviderName());
        assertNull(ref.getProvider());
        assertNull(ref.getProviderName());
        assertEquals("ProviderRef[default]", ref.toString());
    }


    public void testOfProvider() {
        final Provider bc = new BouncyCastleProvider();
        final ProviderRef ref = ProviderRef.of(bc);
        assertTrue(ref.isProviderObject());
        assertFalse(ref.isProviderName());
        assertFalse(ref.isDefault());
        assertSame(bc, ref.getProvider());
        assertNull(ref.getProviderName());
        assertEquals("ProviderRef[provider=BC]", ref.toString());
    }


    public void testOfName() {
        final ProviderRef ref = ProviderRef.ofName("BC");
        assertFalse(ref.isProviderObject());
        assertTrue(ref.isProviderName());
        assertFalse(ref.isDefault());
        assertNull(ref.getProvider());
        assertEquals("BC", ref.getProviderName());
        assertEquals("ProviderRef[providerName=BC]", ref.toString());
    }


    public void testEmptyNameIsKept() {
        // StandardPBEByteEncryptor passes any non-null name to the JCA
        final ProviderRef ref = ProviderRef.ofName("");
        assertTrue(ref.isProviderName());
        assertEquals("", ref.getProviderName());
    }


    public void testNullsMeanDefault() {
        assertSame(ProviderRef.defaultProvider(), ProviderRef.of(null));
        assertSame(ProviderRef.defaultProvider(), ProviderRef.ofName(null));
        assertSame(ProviderRef.defaultProvider(), ProviderRef.from(null, null));
    }


    public void testFromPrecedence() {
        final Provider bc = new BouncyCastleProvider();
        // Provider object wins over name (StandardPBEByteEncryptor, StandardByteDigester)
        final ProviderRef both = ProviderRef.from(bc, "SunJCE");
        assertTrue(both.isProviderObject());
        assertSame(bc, both.getProvider());
        assertNull(both.getProviderName());

        final ProviderRef nameOnly = ProviderRef.from(null, "SunJCE");
        assertTrue(nameOnly.isProviderName());
        assertEquals("SunJCE", nameOnly.getProviderName());

        assertTrue(ProviderRef.from(null, null).isDefault());
    }


    public void testEqualsAndHashCode() {
        final Provider bc1 = new BouncyCastleProvider();
        final Provider bc2 = new BouncyCastleProvider();

        assertEquals(ProviderRef.of(bc1), ProviderRef.of(bc1));
        assertEquals(ProviderRef.of(bc1).hashCode(), ProviderRef.of(bc1).hashCode());
        // Provider objects are compared by identity
        assertFalse(ProviderRef.of(bc1).equals(ProviderRef.of(bc2)));

        assertEquals(ProviderRef.ofName("BC"), ProviderRef.ofName("BC"));
        assertEquals(ProviderRef.ofName("BC").hashCode(), ProviderRef.ofName("BC").hashCode());
        assertFalse(ProviderRef.ofName("BC").equals(ProviderRef.ofName("SunJCE")));

        assertFalse(ProviderRef.ofName("BC").equals(ProviderRef.of(bc1)));
        assertFalse(ProviderRef.ofName("BC").equals(ProviderRef.defaultProvider()));
        assertFalse(ProviderRef.of(bc1).equals(ProviderRef.defaultProvider()));
        assertFalse(ProviderRef.defaultProvider().equals(null));
        assertFalse(ProviderRef.defaultProvider().equals("default"));
        assertEquals(ProviderRef.from(null, null), ProviderRef.defaultProvider());
    }

}
