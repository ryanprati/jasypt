package ftrun4;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

import org.jasypt.crypto.ProviderRef;

/**
 * Bouncy Castle-backed CryptoProvider (discovered through
 * -Djasypt.crypto.provider or ServiceLoader): every default-provider
 * Cipher / SecretKeyFactory / MessageDigest request is served by a
 * Bouncy Castle provider object (not registered in java.security.Security),
 * so BC-only algorithm names work only if the request went through this SPI.
 * Requests are logged like FtRecordingProvider (marker "BC").
 */
public class FtBouncyCastleProvider extends FtRecordingProvider {

    private final Provider bc;

    public FtBouncyCastleProvider() {
        super();
        setMarker("BC");
        try {
            this.bc = (Provider) Class.forName(
                    "org.bouncycastle.jce.provider.BouncyCastleProvider").newInstance();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private boolean useBc(final ProviderRef provider) {
        return provider == null || provider.isDefault();
    }

    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException, NoSuchProviderException {
        if (!useBc(provider)) {
            return super.getCipher(algorithm, provider);
        }
        log("getCipher " + algorithm);
        return Cipher.getInstance(algorithm, this.bc);
    }

    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (!useBc(provider)) {
            return super.getSecretKeyFactory(algorithm, provider);
        }
        log("getSecretKeyFactory " + algorithm);
        return SecretKeyFactory.getInstance(algorithm, this.bc);
    }

    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (!useBc(provider)) {
            return super.getMessageDigest(algorithm, provider);
        }
        log("getMessageDigest " + algorithm);
        return MessageDigest.getInstance(algorithm, this.bc);
    }

}
