package ftrun3;

import java.io.UnsupportedEncodingException;

import org.jasypt.salt.SaltGenerator;

/**
 * Fixed salt generator usable from the CLI (saltGeneratorClassName=...).
 * Equivalent to the golden-vector generator's salt handling: the salt is the
 * first N bytes of the UTF-8 string given (Base64) in system property
 * "ftrun3.saltB64"; "ftrun3.saltIncluded=true" makes the plain salt part of
 * the output (golden fixedMode=included), otherwise it is hidden
 * (fixedMode=hidden, same as FixedStringSaltGenerator).
 */
public class FtGoldenSaltGenerator implements SaltGenerator {

    public byte[] generateSalt(final int lengthBytes) {
        final byte[] all;
        try {
            all = new String(FtB64.decode(System.getProperty("ftrun3.saltB64")), "UTF-8")
                    .getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
        final byte[] result = new byte[lengthBytes];
        System.arraycopy(all, 0, result, 0, lengthBytes);
        return result;
    }

    public boolean includePlainSaltInEncryptionResults() {
        return Boolean.valueOf(System.getProperty("ftrun3.saltIncluded")).booleanValue();
    }

}
