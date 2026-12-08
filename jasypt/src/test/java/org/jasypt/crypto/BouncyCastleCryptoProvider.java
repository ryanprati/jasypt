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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * <p>
 * Test-scope {@link CryptoProvider} backed by Bouncy Castle: Ciphers and
 * SecretKeyFactories always come from a (non-registered)
 * {@link BouncyCastleProvider} object, whatever the {@link ProviderRef}
 * says. MessageDigests come from the same object when no explicit
 * provider (object or name) is requested, and from the requested provider
 * otherwise (exactly like {@link JcaCryptoProvider}). Every other request
 * (SecureRandom, PBE parameter specs, algorithm lists) is served by
 * {@link JcaCryptoProvider}.
 * </p>
 * <p>
 * Bouncy Castle registers the PKCS#12 algorithms that SunJCE calls
 * <tt>PBEWithSHA1AndDESede</tt> and <tt>PBEWithSHA1AndRC2_40</tt> under
 * other names (and has no <tt>PBEWithSHA1AndDESede</tt> SecretKeyFactory),
 * so those JCA names are mapped to the Bouncy Castle ones. Both sides then
 * produce identical output. <tt>PBEWithMD5AndDES</tt> has the same name in
 * both. SunJCE's proprietary <tt>PBEWithMD5AndTripleDES</tt> and
 * <tt>PBEWithHMACSHA512AndAES_256</tt> are not available in Bouncy Castle
 * 1.40.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 */
public class BouncyCastleCryptoProvider extends JcaCryptoProvider {

    /** JCA (SunJCE) name, upper case -> Bouncy Castle name. */
    private static final Map<String,String> BC_NAMES;

    static {
        final Map<String,String> names = new HashMap<String,String>();
        names.put("PBEWITHSHA1ANDDESEDE", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
        names.put("PBEWITHSHA1ANDRC2_40", "PBEWITHSHAAND40BITRC2-CBC");
        BC_NAMES = Collections.unmodifiableMap(names);
    }

    private final Provider bouncyCastle = new BouncyCastleProvider();


    public BouncyCastleCryptoProvider() {
        super();
    }


    /**
     * @param algorithm a JCA algorithm name.
     * @return the name under which Bouncy Castle provides it.
     */
    private static String toBouncyCastleName(final String algorithm) {
        final String bcName = BC_NAMES.get(algorithm.toUpperCase(Locale.ENGLISH));
        return (bcName == null ? algorithm : bcName);
    }


    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException {
        return Cipher.getInstance(toBouncyCastleName(algorithm), this.bouncyCastle);
    }


    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException {
        return SecretKeyFactory.getInstance(toBouncyCastleName(algorithm), this.bouncyCastle);
    }


    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (provider == null || provider.isDefault()) {
            return MessageDigest.getInstance(algorithm, this.bouncyCastle);
        }
        return super.getMessageDigest(algorithm, provider);
    }

}
