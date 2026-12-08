package ftrun3;

import java.io.FileWriter;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.ProviderRef;

/**
 * Functional-test CryptoProvider (milestone 3). Delegates to JcaCryptoProvider
 * and appends "<marker> getMessageDigest <algorithm> <providerRef>" to the file
 * named by system property "ftrun3.log" for every MessageDigest request, so
 * routing of digests/password hashing through the SPI is observable.
 */
public class FtDigestRecordingProvider extends JcaCryptoProvider {

    private final String marker;

    public FtDigestRecordingProvider() {
        this("GLOBAL");
    }

    public FtDigestRecordingProvider(final String marker) {
        super();
        this.marker = marker;
    }

    protected void log(final String line) {
        final String path = System.getProperty("ftrun3.log");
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

    static String describe(final ProviderRef provider) {
        if (provider == null || provider.isDefault()) {
            return "default";
        }
        if (provider.isProviderObject()) {
            return "object:" + provider.getProvider().getName();
        }
        return "name:" + provider.getProviderName();
    }

    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        log("getMessageDigest " + algorithm + " " + describe(provider));
        return super.getMessageDigest(algorithm, provider);
    }

}
