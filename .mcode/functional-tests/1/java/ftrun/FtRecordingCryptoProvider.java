package ftrun;

import java.io.FileWriter;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Set;
import java.util.TreeSet;

import org.jasypt.crypto.JcaCryptoProvider;

/**
 * Functional-test CryptoProvider. Delegates everything to JcaCryptoProvider but:
 *  - appends "<marker> getSecureRandom <algorithm>" to the file named by the
 *    system property "ftrun.log" (if set), and
 *  - adds a visible marker algorithm "FTRUN-<marker>" to every getAlgorithms()
 *    result, so routing through the SPI is observable from listAlgorithms.
 */
public class FtRecordingCryptoProvider extends JcaCryptoProvider {

    protected String marker() {
        return "RECORDING";
    }

    private void log(final String line) {
        final String path = System.getProperty("ftrun.log");
        if (path == null) {
            return;
        }
        try {
            final FileWriter w = new FileWriter(path, true);
            try {
                w.write(marker() + " " + line + "\n");
            } finally {
                w.close();
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public SecureRandom getSecureRandom(final String algorithm) throws NoSuchAlgorithmException {
        log("getSecureRandom " + algorithm);
        return super.getSecureRandom(algorithm);
    }

    public Set<String> getAlgorithms(final String serviceType) {
        log("getAlgorithms " + serviceType);
        final Set<String> result = new TreeSet<String>(super.getAlgorithms(serviceType));
        if ("Cipher".equals(serviceType)) {
            result.add("PBE-FTRUN-" + marker());
        } else {
            result.add("FTRUN-" + marker());
        }
        return result;
    }

}
