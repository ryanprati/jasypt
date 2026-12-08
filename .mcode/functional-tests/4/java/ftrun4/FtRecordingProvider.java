package ftrun4;

import java.io.FileWriter;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.ProviderRef;

/**
 * CryptoProvider that delegates to the default JCA provider and appends one
 * line per Cipher / SecretKeyFactory / MessageDigest request to the file named
 * by the system property "ftrun4.log": "<marker> <method> <algorithm>".
 * The marker is a Spring bean property so that a test can tell several
 * provider beans of the same context apart.
 */
public class FtRecordingProvider extends JcaCryptoProvider {

    private String marker = "GLOBAL";

    public FtRecordingProvider() {
        super();
    }

    public void setMarker(final String marker) {
        this.marker = marker;
    }

    protected void log(final String line) {
        final String path = System.getProperty("ftrun4.log");
        if (path == null) {
            return;
        }
        try {
            final FileWriter w = new FileWriter(path, true);
            try {
                w.write(this.marker + " " + line + "\n");
            } finally {
                w.close();
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException, NoSuchProviderException {
        log("getCipher " + algorithm);
        return super.getCipher(algorithm, provider);
    }

    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        log("getSecretKeyFactory " + algorithm);
        return super.getSecretKeyFactory(algorithm, provider);
    }

    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        log("getMessageDigest " + algorithm);
        return super.getMessageDigest(algorithm, provider);
    }

}
