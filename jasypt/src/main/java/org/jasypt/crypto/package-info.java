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
/**
 * <p>
 * Central, swappable access point for every cryptographic primitive used by
 * jasypt (crypto-agility layer).
 * </p>
 * <p>
 * The main types are:
 * </p>
 * <ul>
 *   <li>{@link org.jasypt.crypto.CryptoProvider}: the Service Provider
 *       Interface (SPI) that serves every <tt>Cipher</tt>,
 *       <tt>SecretKeyFactory</tt>, <tt>MessageDigest</tt> and
 *       <tt>SecureRandom</tt> request, PBE parameter specification and
 *       algorithm enumeration.</li>
 *   <li>{@link org.jasypt.crypto.ProviderRef}: an immutable reference to a
 *       JCA provider object, a provider name, or the default provider. It
 *       carries the existing <tt>setProvider</tt>/<tt>setProviderName</tt>
 *       options of encryptors and digesters to the SPI.</li>
 *   <li>{@link org.jasypt.crypto.JcaCryptoProvider}: the built-in
 *       implementation, which reproduces exactly the JCA lookups jasypt has
 *       always performed.</li>
 *   <li>{@link org.jasypt.crypto.CryptoProviders}: resolution of the
 *       JVM-wide default provider (programmatic, system property
 *       <tt>jasypt.crypto.provider</tt>, <tt>ServiceLoader</tt>,
 *       built-in).</li>
 *   <li>{@link org.jasypt.crypto.CryptoPolicy} and
 *       {@link org.jasypt.crypto.AlgorithmProfile}: named algorithm profiles
 *       (<tt>pbe.default</tt>, <tt>digest.default</tt>,
 *       <tt>random.salt</tt>...) whose built-in values are the defaults
 *       jasypt has always used, configurable through system properties,
 *       environment variables or a <tt>jasypt-crypto.properties</tt>
 *       file.</li>
 * </ul>
 * <p>
 * This package is meant to be the only place in jasypt where JCA factory
 * methods (<tt>getInstance(...)</tt>) are called directly; the rest of the
 * library obtains its cryptographic primitives through the default
 * {@link org.jasypt.crypto.CryptoProvider}.
 * </p>
 *
 * @since 1.9.4
 */
package org.jasypt.crypto;
