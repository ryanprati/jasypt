package ftrun2;

import java.io.FileWriter;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.ProviderRef;

/**
 * Milestone 2 functional-test CryptoProvider. Delegates to JcaCryptoProvider
 * and appends one line per SPI call to the file named by the system property
 * "ftrun2.log" (if set):
 *   getSecretKeyFactory <alg> <providerRef>
 *   getCipher <alg> <providerRef>
 *   createPBEParameterSpec salt=<n> iterations=<n> iv=<n|null>
 *   getSecureRandom <alg>
 */
public class FtPbeRecordingProvider extends JcaCryptoProvider {

    static void log(final String line) {
        final String path = System.getProperty("ftrun2.log");
        if (path == null) {
            return;
        }
        try {
            final FileWriter w = new FileWriter(path, true);
            try {
                w.write(line + "\n");
            } finally {
                w.close();
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String ref(final ProviderRef provider) {
        if (provider == null || provider.isDefault()) {
            return "default";
        }
        if (provider.isProviderName()) {
            return "name:" + provider.getProviderName();
        }
        return "object:" + provider.getProvider().getName();
    }

    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException, NoSuchProviderException {
        log("getCipher " + algorithm + " " + ref(provider));
        return super.getCipher(algorithm, provider);
    }

    public SecretKeyFactory getSecretKeyFactory(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        log("getSecretKeyFactory " + algorithm + " " + ref(provider));
        return super.getSecretKeyFactory(algorithm, provider);
    }

    public AlgorithmParameterSpec createPBEParameterSpec(
            final byte[] salt, final int iterations, final byte[] ivOrNull) {
        log("createPBEParameterSpec salt=" + salt.length + " iterations=" + iterations
                + " iv=" + (ivOrNull == null ? "null" : String.valueOf(ivOrNull.length)));
        return super.createPBEParameterSpec(salt, iterations, ivOrNull);
    }

    public SecureRandom getSecureRandom(final String algorithm) throws NoSuchAlgorithmException {
        log("getSecureRandom " + algorithm);
        return super.getSecureRandom(algorithm);
    }

}
