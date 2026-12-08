package ftrun2;

import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

import org.jasypt.crypto.JcaCryptoProvider;
import org.jasypt.crypto.ProviderRef;

/**
 * Milestone 2 functional-test CryptoProvider that refuses every Cipher
 * request. If the PBE encryptor obtains its Cipher through the SPI, CLI
 * encryption must fail; a direct Cipher.getInstance would bypass it.
 */
public class FtRefusingCipherProvider extends JcaCryptoProvider {

    public Cipher getCipher(final String algorithm, final ProviderRef provider)
            throws NoSuchAlgorithmException, NoSuchPaddingException, NoSuchProviderException {
        throw new NoSuchAlgorithmException("ftrun2 refused cipher " + algorithm);
    }

}
