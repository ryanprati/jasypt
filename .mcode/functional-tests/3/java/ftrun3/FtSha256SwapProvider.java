package ftrun3;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

import org.jasypt.crypto.ProviderRef;

/**
 * Functional-test CryptoProvider that ALWAYS hands out a SHA-256 MessageDigest,
 * whatever algorithm is requested. If digests really come from the SPI, an
 * MD5 digest request produces a 32-byte (SHA-256) hash, which is observable in
 * the output length/value.
 */
public class FtSha256SwapProvider extends FtDigestRecordingProvider {

    public FtSha256SwapProvider() {
        super("SWAP");
    }

    public MessageDigest getMessageDigest(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        log("getMessageDigest " + algorithm + " " + describe(provider) + " -> SHA-256");
        return MessageDigest.getInstance("SHA-256");
    }

}
