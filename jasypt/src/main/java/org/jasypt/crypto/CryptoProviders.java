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

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Modifier;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Iterator;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;

import org.jasypt.exceptions.EncryptionInitializationException;

/**
 * <p>
 * Holder of the JVM-wide default {@link CryptoProvider}.
 * </p>
 * <p>
 * The default provider is resolved lazily, the first time
 * {@link #getDefault()} is called, and then kept. Resolution order:
 * </p>
 * <ol>
 *   <li>A provider set programmatically with
 *       {@link #setDefault(CryptoProvider)}.</li>
 *   <li>The class named by the system property
 *       <tt>jasypt.crypto.provider</tt> ({@link #SYSTEM_PROPERTY_PROVIDER}),
 *       which must implement {@link CryptoProvider} and have a public no-arg
 *       constructor. The class is loaded with the thread context class
 *       loader and, if not found there, with the class loader of this class.
 *       If the property is set (to a non-blank value) but the class cannot be
 *       loaded or instantiated, an
 *       {@link EncryptionInitializationException} is thrown: there is no
 *       silent fallback to another provider.</li>
 *   <li>The first provider found by {@link ServiceLoader} in
 *       <tt>META-INF/services/org.jasypt.crypto.CryptoProvider</tt> files,
 *       using the thread context class loader (or the class loader of this
 *       class if there is no context class loader).</li>
 *   <li>A new {@link JcaCryptoProvider}, which keeps the behaviour jasypt has
 *       always had.</li>
 * </ol>
 * <p>
 * Resolution is thread-safe (double-checked locking on a volatile field) and
 * happens only once, unless {@link #setDefault(CryptoProvider)} is called
 * with <tt>null</tt> or {@link #reset()} is called.
 * </p>
 * <p>
 * Changing the default provider only affects objects that obtain the
 * provider afterwards: encryptors and digesters consult it during their
 * initialization.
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
public final class CryptoProviders {

    /**
     * Name of the system property that can specify the fully qualified class
     * name of the default {@link CryptoProvider}:
     * <tt>jasypt.crypto.provider</tt>.
     */
    public static final String SYSTEM_PROPERTY_PROVIDER = "jasypt.crypto.provider";

    private static final Object LOCK = new Object();

    private static volatile CryptoProvider defaultProvider = null;


    /**
     * <p>
     * Returns the default {@link CryptoProvider}, resolving it first if
     * needed (see the class documentation for the resolution order).
     * </p>
     *
     * @return the default provider (never <tt>null</tt>).
     * @throws EncryptionInitializationException if the
     *         <tt>jasypt.crypto.provider</tt> system property names a class
     *         that cannot be used, or a <tt>ServiceLoader</tt> configuration
     *         file is invalid.
     */
    public static CryptoProvider getDefault() {
        CryptoProvider result = defaultProvider;
        if (result == null) {
            synchronized (LOCK) {
                result = defaultProvider;
                if (result == null) {
                    result = resolve();
                    defaultProvider = result;
                }
            }
        }
        return result;
    }


    /**
     * <p>
     * Sets the default {@link CryptoProvider}. This takes precedence over
     * every other configuration mechanism.
     * </p>
     * <p>
     * Setting <tt>null</tt> discards the current default, so that it is
     * resolved again (system property, <tt>ServiceLoader</tt>, built-in) the
     * next time {@link #getDefault()} is called.
     * </p>
     *
     * @param provider the new default provider, or <tt>null</tt>.
     */
    public static void setDefault(final CryptoProvider provider) {
        synchronized (LOCK) {
            defaultProvider = provider;
        }
    }


    /**
     * <p>
     * Discards the current default provider (whether set programmatically or
     * resolved), so that it is resolved again on the next call to
     * {@link #getDefault()}. Equivalent to <tt>setDefault(null)</tt>.
     * </p>
     * <p>
     * <b>This method is meant for tests</b>, which need to restore a clean
     * state after changing the default provider.
     * </p>
     */
    public static void reset() {
        setDefault(null);
    }


    /**
     * <p>
     * Obtains a {@link SecureRandom} for the specified algorithm from the
     * specified {@link CryptoProvider}, or from the default provider
     * ({@link #getDefault()}) if it is <tt>null</tt>.
     * </p>
     * <p>
     * There is no fallback to another algorithm or provider: if the algorithm
     * is not available, the {@link NoSuchAlgorithmException} is wrapped in an
     * {@link EncryptionInitializationException}.
     * </p>
     *
     * @param cryptoProvider the provider to be used, or <tt>null</tt> for the
     *        default provider.
     * @param secureRandomAlgorithm the secure random algorithm.
     * @return the {@link SecureRandom} (never <tt>null</tt>).
     * @throws EncryptionInitializationException if the algorithm is not
     *         available from the provider.
     */
    public static SecureRandom obtainSecureRandom(
            final CryptoProvider cryptoProvider, final String secureRandomAlgorithm) {
        final CryptoProvider provider =
            (cryptoProvider == null ? getDefault() : cryptoProvider);
        try {
            return provider.getSecureRandom(secureRandomAlgorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new EncryptionInitializationException(e);
        }
    }



    private static CryptoProvider resolve() {

        final String className = readProviderProperty();
        if (className != null && className.trim().length() > 0) {
            return instantiate(className.trim());
        }

        final CryptoProvider serviceProvider = loadFromServiceLoader();
        if (serviceProvider != null) {
            return serviceProvider;
        }

        return new JcaCryptoProvider();

    }


    private static String readProviderProperty() {
        try {
            return System.getProperty(SYSTEM_PROPERTY_PROVIDER);
        } catch (SecurityException e) {
            // Access denied: behave as if the property were not set
            return null;
        }
    }


    private static ClassLoader getContextOrOwnClassLoader() {
        try {
            final ClassLoader contextClassLoader =
                Thread.currentThread().getContextClassLoader();
            if (contextClassLoader != null) {
                return contextClassLoader;
            }
        } catch (SecurityException e) {
            // Access denied: use our own class loader
        }
        return CryptoProviders.class.getClassLoader();
    }


    private static CryptoProvider loadFromServiceLoader() {
        try {
            final ServiceLoader<CryptoProvider> loader =
                ServiceLoader.load(CryptoProvider.class, getContextOrOwnClassLoader());
            final Iterator<CryptoProvider> iterator = loader.iterator();
            if (iterator.hasNext()) {
                return iterator.next();
            }
            return null;
        } catch (SecurityException e) {
            // Access denied: behave as if no provider were declared
            return null;
        } catch (ServiceConfigurationError e) {
            throw new EncryptionInitializationException(
                    "Could not load " + CryptoProvider.class.getName() +
                    " implementation declared in META-INF/services/" +
                    CryptoProvider.class.getName() + ": " + e.getMessage(), e);
        }
    }


    private static Class<?> loadClass(final String className) throws ClassNotFoundException {
        final ClassLoader contextClassLoader =
            Thread.currentThread().getContextClassLoader();
        if (contextClassLoader != null) {
            try {
                return Class.forName(className, true, contextClassLoader);
            } catch (ClassNotFoundException e) {
                // Not visible from the context class loader: try our own
            }
        }
        return Class.forName(className, true, CryptoProviders.class.getClassLoader());
    }


    private static CryptoProvider instantiate(final String className) {

        final String errorPrefix =
            "Cannot use class \"" + className + "\" specified by system property \"" +
            SYSTEM_PROPERTY_PROVIDER + "\" as " + CryptoProvider.class.getName() + ": ";

        final Class<?> providerClass;
        try {
            providerClass = loadClass(className);
        } catch (ClassNotFoundException e) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class not found", e);
        } catch (LinkageError e) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class could not be loaded", e);
        }

        if (!CryptoProvider.class.isAssignableFrom(providerClass)) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class does not implement " +
                    CryptoProvider.class.getName());
        }
        if (providerClass.isInterface() || Modifier.isAbstract(providerClass.getModifiers())) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class is abstract");
        }

        final Constructor<?> constructor;
        try {
            constructor = providerClass.getConstructor(new Class[0]);
        } catch (NoSuchMethodException e) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class does not have a public no-arg constructor", e);
        }

        try {
            return (CryptoProvider) constructor.newInstance(new Object[0]);
        } catch (InvocationTargetException e) {
            throw new EncryptionInitializationException(
                    errorPrefix + "constructor threw an exception", e.getCause());
        } catch (Exception e) {
            throw new EncryptionInitializationException(
                    errorPrefix + "class could not be instantiated", e);
        }

    }


    private CryptoProviders() {
        super();
    }

}
