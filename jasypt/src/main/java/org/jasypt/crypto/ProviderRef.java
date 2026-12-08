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

/**
 * <p>
 * Immutable reference to the JCA provider that a {@link CryptoProvider}
 * should use for a lookup. A <tt>ProviderRef</tt> holds exactly one of:
 * </p>
 * <ul>
 *   <li>a {@link Provider} object (see {@link #of(Provider)}),</li>
 *   <li>a provider name registered in {@link java.security.Security}
 *       (see {@link #ofName(String)}), or</li>
 *   <li>nothing, meaning "use the default provider selection of the JCA"
 *       (see {@link #defaultProvider()}).</li>
 * </ul>
 * <p>
 * This mirrors the <tt>setProvider(Provider)</tt> /
 * <tt>setProviderName(String)</tt> options of the jasypt encryptors and
 * digesters, which can be converted with {@link #from(Provider, String)}
 * keeping their precedence (a provider object wins over a provider name).
 * </p>
 * <p>
 * Provider objects are compared by identity, as the JCA uses the exact
 * object passed to <tt>getInstance(algorithm, provider)</tt>.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 *
 * @author The JASYPT team
 *
 */
public final class ProviderRef {

    private static final ProviderRef DEFAULT = new ProviderRef(null, null);

    private final Provider provider;
    private final String providerName;


    private ProviderRef(final Provider provider, final String providerName) {
        super();
        this.provider = provider;
        this.providerName = providerName;
    }


    /**
     * <p>
     * Returns a reference to the specified provider object. If
     * <tt>provider</tt> is <tt>null</tt>, {@link #defaultProvider()} is
     * returned.
     * </p>
     *
     * @param provider the provider object.
     * @return the reference.
     */
    public static ProviderRef of(final Provider provider) {
        if (provider == null) {
            return DEFAULT;
        }
        return new ProviderRef(provider, null);
    }


    /**
     * <p>
     * Returns a reference to the provider registered with the specified
     * name. If <tt>providerName</tt> is <tt>null</tt>,
     * {@link #defaultProvider()} is returned. Any other value (including the
     * empty String) is kept as is and passed to the JCA, which keeps the
     * JCA error behaviour for invalid names.
     * </p>
     *
     * @param providerName the provider name.
     * @return the reference.
     */
    public static ProviderRef ofName(final String providerName) {
        if (providerName == null) {
            return DEFAULT;
        }
        return new ProviderRef(null, providerName);
    }


    /**
     * <p>
     * Returns the (singleton) reference meaning "use the default JCA provider
     * selection".
     * </p>
     *
     * @return the default reference.
     */
    public static ProviderRef defaultProvider() {
        return DEFAULT;
    }


    /**
     * <p>
     * Converts the provider configuration of a jasypt encryptor or digester
     * into a reference, applying the precedence those classes have always
     * applied: if <tt>provider</tt> is not <tt>null</tt> it is used (and
     * <tt>providerName</tt> is ignored); else, if <tt>providerName</tt> is
     * not <tt>null</tt> it is used; else the default provider is used.
     * </p>
     *
     * @param provider the provider object (may be <tt>null</tt>).
     * @param providerName the provider name (may be <tt>null</tt>).
     * @return the reference.
     */
    public static ProviderRef from(final Provider provider, final String providerName) {
        if (provider != null) {
            return of(provider);
        }
        return ofName(providerName);
    }


    /**
     * <p>
     * Returns the provider object, or <tt>null</tt> if this reference does not
     * hold a provider object.
     * </p>
     *
     * @return the provider object.
     */
    public Provider getProvider() {
        return this.provider;
    }


    /**
     * <p>
     * Returns the provider name, or <tt>null</tt> if this reference does not
     * hold a provider name.
     * </p>
     *
     * @return the provider name.
     */
    public String getProviderName() {
        return this.providerName;
    }


    /**
     * <p>
     * Returns whether this reference holds a provider object.
     * </p>
     *
     * @return true if it holds a provider object, false otherwise.
     */
    public boolean isProviderObject() {
        return this.provider != null;
    }


    /**
     * <p>
     * Returns whether this reference holds a provider name.
     * </p>
     *
     * @return true if it holds a provider name, false otherwise.
     */
    public boolean isProviderName() {
        return this.providerName != null;
    }


    /**
     * <p>
     * Returns whether this reference means "default provider".
     * </p>
     *
     * @return true if this is the default reference, false otherwise.
     */
    public boolean isDefault() {
        return this.provider == null && this.providerName == null;
    }


    public boolean equals(final Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ProviderRef)) {
            return false;
        }
        final ProviderRef other = (ProviderRef) obj;
        if (this.provider != other.provider) {
            return false;
        }
        if (this.providerName == null) {
            return other.providerName == null;
        }
        return this.providerName.equals(other.providerName);
    }


    public int hashCode() {
        if (this.provider != null) {
            return 31 + System.identityHashCode(this.provider);
        }
        if (this.providerName != null) {
            return 17 + this.providerName.hashCode();
        }
        return 0;
    }


    public String toString() {
        if (this.provider != null) {
            return "ProviderRef[provider=" + this.provider.getName() + "]";
        }
        if (this.providerName != null) {
            return "ProviderRef[providerName=" + this.providerName + "]";
        }
        return "ProviderRef[default]";
    }

}
