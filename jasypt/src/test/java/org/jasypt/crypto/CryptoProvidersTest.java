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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;

import junit.framework.TestCase;

import org.jasypt.exceptions.EncryptionInitializationException;


public class CryptoProvidersTest extends TestCase {

    private String previousSystemProperty;
    private ClassLoader previousContextClassLoader;
    private File tempDir;


    /**
     * Provider without a public no-arg constructor.
     */
    public static class NoDefaultConstructorCryptoProvider extends RecordingCryptoProvider {
        public NoDefaultConstructorCryptoProvider(final String argument) {
            super();
        }
    }


    /**
     * Provider whose constructor fails.
     */
    public static class FailingCryptoProvider extends RecordingCryptoProvider {
        public FailingCryptoProvider() {
            super();
            throw new IllegalStateException("failing on purpose");
        }
    }


    /**
     * Class loader that defines one specific class itself (from the bytes
     * visible through its parent) and delegates everything else.
     */
    private static final class ChildFirstClassLoader extends ClassLoader {
        
        private final String className;
        
        ChildFirstClassLoader(final String className, final ClassLoader parent) {
            super(parent);
            this.className = className;
        }
        
        protected synchronized Class<?> loadClass(final String name, final boolean resolve) 
                throws ClassNotFoundException {
            if (!this.className.equals(name)) {
                return super.loadClass(name, resolve);
            }
            Class<?> clazz = findLoadedClass(name);
            if (clazz == null) {
                final String resource = name.replace('.', '/') + ".class";
                final InputStream in = getParent().getResourceAsStream(resource);
                if (in == null) {
                    throw new ClassNotFoundException(name);
                }
                try {
                    final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    final byte[] buffer = new byte[4096];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        bytes.write(buffer, 0, read);
                    }
                    final byte[] classBytes = bytes.toByteArray();
                    clazz = defineClass(name, classBytes, 0, classBytes.length);
                } catch (IOException e) {
                    throw new ClassNotFoundException(name, e);
                } finally {
                    try {
                        in.close();
                    } catch (IOException e) {
                        // ignore
                    }
                }
            }
            if (resolve) {
                resolveClass(clazz);
            }
            return clazz;
        }
        
    }
    
    
    protected void setUp() throws Exception {
        super.setUp();
        this.previousSystemProperty = System.getProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        this.previousContextClassLoader = Thread.currentThread().getContextClassLoader();
        System.getProperties().remove(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        CryptoProviders.reset();
    }


    protected void tearDown() throws Exception {
        if (this.previousSystemProperty == null) {
            System.getProperties().remove(CryptoProviders.SYSTEM_PROPERTY_PROVIDER);
        } else {
            System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, this.previousSystemProperty);
        }
        Thread.currentThread().setContextClassLoader(this.previousContextClassLoader);
        CryptoProviders.reset();
        if (this.tempDir != null) {
            deleteRecursively(this.tempDir);
        }
        super.tearDown();
    }


    private static void deleteRecursively(final File file) {
        final File[] children = file.listFiles();
        if (children != null) {
            for (int i = 0; i < children.length; i++) {
                deleteRecursively(children[i]);
            }
        }
        file.delete();
    }


    /*
     * Creates a temporary classpath root containing a
     * META-INF/services/org.jasypt.crypto.CryptoProvider file with the
     * specified content, and returns a class loader (child of the current
     * one) that sees it.
     */
    private ClassLoader createServiceLoaderClassLoader(final String servicesFileContent) throws IOException {
        this.tempDir = File.createTempFile("jasypt-crypto-sl", "");
        if (!this.tempDir.delete() || !this.tempDir.mkdirs()) {
            throw new IOException("Cannot create temp dir " + this.tempDir);
        }
        final File servicesDir = new File(this.tempDir, "META-INF" + File.separator + "services");
        if (!servicesDir.mkdirs()) {
            throw new IOException("Cannot create dir " + servicesDir);
        }
        final File servicesFile = new File(servicesDir, CryptoProvider.class.getName());
        final OutputStream out = new FileOutputStream(servicesFile);
        try {
            out.write(servicesFileContent.getBytes("UTF-8"));
        } finally {
            out.close();
        }
        return new URLClassLoader(
                new URL[] { this.tempDir.toURI().toURL() },
                CryptoProvidersTest.class.getClassLoader());
    }



    public void testDefaultIsJcaCryptoProvider() throws Exception {
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertNotNull(provider);
        assertEquals(JcaCryptoProvider.class, provider.getClass());
        // Resolved only once
        assertSame(provider, CryptoProviders.getDefault());
    }


    public void testNoServicesFileOnDefaultClasspath() throws Exception {
        // Guard: a META-INF/services/org.jasypt.crypto.CryptoProvider on the
        // default test classpath would change the default provider of every
        // other test. The ServiceLoader discovery fork gets its services file
        // from src/test/serviceloader through its own surefire execution only.
        final String resource = "META-INF/services/" + CryptoProvider.class.getName();
        assertNull(CryptoProvidersTest.class.getClassLoader().getResource(resource));
        if (this.previousContextClassLoader != null) {
            assertNull(this.previousContextClassLoader.getResource(resource));
        }
    }


    public void testNullContextClassLoaderFallsBackToOwnLoader() throws Exception {
        Thread.currentThread().setContextClassLoader(null);
        assertEquals(JcaCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testSetDefaultWins() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, ServiceLoadedCryptoProvider.class.getName());
        Thread.currentThread().setContextClassLoader(
                createServiceLoaderClassLoader(ServiceLoadedCryptoProvider.class.getName() + "\n"));
        CryptoProviders.setDefault(recording);
        assertSame(recording, CryptoProviders.getDefault());
        assertSame(recording, CryptoProviders.getDefault());
    }


    public void testSetDefaultNullReResolves() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        assertSame(recording, CryptoProviders.getDefault());
        CryptoProviders.setDefault(null);
        assertEquals(JcaCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testResetReResolves() throws Exception {
        final CryptoProvider first = CryptoProviders.getDefault();
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, RecordingCryptoProvider.class.getName());
        // Still the cached one
        assertSame(first, CryptoProviders.getDefault());
        CryptoProviders.reset();
        assertEquals(RecordingCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testSystemPropertyClassName() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, RecordingCryptoProvider.class.getName());
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertEquals(RecordingCryptoProvider.class, provider.getClass());
        assertSame(provider, CryptoProviders.getDefault());
    }


    public void testSystemPropertyIsTrimmed() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, "  " + RecordingCryptoProvider.class.getName() + " ");
        assertEquals(RecordingCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testBlankSystemPropertyIsIgnored() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, "  ");
        assertEquals(JcaCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testSystemPropertyWinsOverServiceLoader() throws Exception {
        Thread.currentThread().setContextClassLoader(
                createServiceLoaderClassLoader(ServiceLoadedCryptoProvider.class.getName() + "\n"));
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, RecordingCryptoProvider.class.getName());
        assertEquals(RecordingCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testSystemPropertyClassNotFound() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, "org.jasypt.crypto.DoesNotExistCryptoProvider");
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("org.jasypt.crypto.DoesNotExistCryptoProvider") >= 0);
            assertTrue(e.getMessage(), e.getMessage().indexOf(CryptoProviders.SYSTEM_PROPERTY_PROVIDER) >= 0);
            assertTrue(e.getMessage(), e.getMessage().indexOf("not found") >= 0);
        }
        // No silent fallback: still failing
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            // expected
        }
    }


    public void testSystemPropertyClassNotACryptoProvider() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, String.class.getName());
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("does not implement") >= 0);
        }
    }


    public void testSystemPropertyAbstractClass() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, CryptoProvider.class.getName());
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("abstract") >= 0);
        }
    }


    public void testSystemPropertyClassWithoutNoArgConstructor() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, NoDefaultConstructorCryptoProvider.class.getName());
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("no-arg constructor") >= 0);
        }
    }


    public void testSystemPropertyClassWithFailingConstructor() throws Exception {
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, FailingCryptoProvider.class.getName());
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof IllegalStateException);
        }
    }


    public void testSystemPropertyClassLoadedWithContextClassLoaderFirst() throws Exception {
        final ChildFirstClassLoader loader = 
            new ChildFirstClassLoader(
                    ServiceLoadedCryptoProvider.class.getName(), 
                    CryptoProvidersTest.class.getClassLoader());
        Thread.currentThread().setContextClassLoader(loader);
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, ServiceLoadedCryptoProvider.class.getName());
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertEquals(ServiceLoadedCryptoProvider.class.getName(), provider.getClass().getName());
        // Defined by the context class loader, not by the loader of CryptoProviders
        assertSame(loader, provider.getClass().getClassLoader());
        assertNotSame(ServiceLoadedCryptoProvider.class, provider.getClass());
    }
    
    
    public void testSystemPropertyClassFallsBackToOwnClassLoader() throws Exception {
        // A context class loader that cannot see the class at all
        Thread.currentThread().setContextClassLoader(new ClassLoader(null) {
            // only bootstrap classes visible
        });
        System.setProperty(CryptoProviders.SYSTEM_PROPERTY_PROVIDER, RecordingCryptoProvider.class.getName());
        assertEquals(RecordingCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }
    
    
    public void testServiceLoaderDiscovery() throws Exception {
        Thread.currentThread().setContextClassLoader(
                createServiceLoaderClassLoader(
                        "# comment\n" + ServiceLoadedCryptoProvider.class.getName() + "\n"));
        final CryptoProvider provider = CryptoProviders.getDefault();
        assertEquals(ServiceLoadedCryptoProvider.class, provider.getClass());
        assertSame(provider, CryptoProviders.getDefault());
    }


    public void testServiceLoaderFirstEntryWins() throws Exception {
        Thread.currentThread().setContextClassLoader(
                createServiceLoaderClassLoader(
                        ServiceLoadedCryptoProvider.class.getName() + "\n" +
                        RecordingCryptoProvider.class.getName() + "\n"));
        assertEquals(ServiceLoadedCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testServiceLoaderInvalidEntry() throws Exception {
        Thread.currentThread().setContextClassLoader(
                createServiceLoaderClassLoader("org.jasypt.crypto.DoesNotExistCryptoProvider\n"));
        try {
            CryptoProviders.getDefault();
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getMessage(), e.getMessage().indexOf("META-INF/services") >= 0);
        }
    }


    public void testServiceLoaderNotUsedWhenNotOnContextClassLoader() throws Exception {
        // Make sure a services file in an unrelated loader is not picked up
        createServiceLoaderClassLoader(ServiceLoadedCryptoProvider.class.getName() + "\n");
        assertEquals(JcaCryptoProvider.class, CryptoProviders.getDefault().getClass());
    }


    public void testConcurrentResolutionReturnsSameInstance() throws Exception {
        final CryptoProvider[] results = new CryptoProvider[8];
        final Thread[] threads = new Thread[results.length];
        for (int i = 0; i < threads.length; i++) {
            final int index = i;
            threads[i] = new Thread() {
                public void run() {
                    results[index] = CryptoProviders.getDefault();
                }
            };
        }
        for (int i = 0; i < threads.length; i++) {
            threads[i].start();
        }
        for (int i = 0; i < threads.length; i++) {
            threads[i].join();
        }
        for (int i = 0; i < results.length; i++) {
            assertNotNull(results[i]);
            assertSame(results[0], results[i]);
        }
    }


    public void testObtainSecureRandomUsesSpecifiedProvider() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        assertNotNull(CryptoProviders.obtainSecureRandom(recording, "SHA1PRNG"));
        assertEquals(1, recording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
    }


    public void testObtainSecureRandomNullUsesDefault() throws Exception {
        final RecordingCryptoProvider recording = new RecordingCryptoProvider();
        CryptoProviders.setDefault(recording);
        assertNotNull(CryptoProviders.obtainSecureRandom(null, "SHA1PRNG"));
        assertEquals(1, recording.countCalls(RecordingCryptoProvider.GET_SECURE_RANDOM));
    }


    public void testObtainSecureRandomUnknownAlgorithm() throws Exception {
        try {
            CryptoProviders.obtainSecureRandom(new JcaCryptoProvider(), "NO-SUCH-PRNG");
            fail("EncryptionInitializationException expected");
        } catch (EncryptionInitializationException e) {
            assertTrue(e.getCause() instanceof java.security.NoSuchAlgorithmException);
        }
    }

}
