package ftrun3;

import org.jasypt.digest.PooledStringDigester;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.config.SimpleStringDigesterConfig;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307MD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SHAPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SMD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SSHAPasswordEncryptor;

/**
 * Tiny command-line harness (milestone 3 functional tests) exposing the jasypt
 * digest / password-hashing library API that has no CLI of its own. Inputs
 * are Base64(UTF-8) to keep argv encoding out of the picture.
 *
 * Ops:
 *   pw-encrypt  SPEC pwB64            -> prints encryptPassword(pw)
 *   pw-check    SPEC pwB64 encrypted  -> prints checkPassword(pw, encrypted)
 *   plain-digest ALG|default msgB64   -> prints Base64(util Digester.digest(msg))
 *   str-digest  msgB64                -> StandardStringDigester (defaults) digest
 *   str-matches msgB64 digest         -> StandardStringDigester (defaults) matches
 *   pooled-digest msgB64              -> PooledStringDigester (pool 2) digest
 *   pooled-matches msgB64 digest      -> PooledStringDigester (pool 2) matches
 *   byte-digest msgB64                -> Base64(StandardByteDigester.digest)
 *   instance-provider MARKER msgB64   -> StandardStringDigester.setCryptoProvider(recording MARKER)
 *   config-provider MARKER msgB64     -> SimpleStringDigesterConfig.setCryptoProvider(recording MARKER)
 *   profile-digest PROFILE msgB64     -> StandardStringDigester.setProfile(PROFILE) digest
 *
 * SPEC: Basic | Strong | Configurable[:ALG][:plainDigest][:hexadecimal]
 *       | RFC2307MD5 | RFC2307SMD5 | RFC2307SHA | RFC2307SSHA
 * On exception: "EXCEPTION <class>: <message>" on stderr, exit code 3.
 */
public final class FtDigestHarness {

    static String text(final String b64) throws Exception {
        return new String(FtB64.decode(b64), "UTF-8");
    }

    static PasswordEncryptor encryptor(final String spec) {
        if ("Basic".equals(spec)) {
            return new BasicPasswordEncryptor();
        } else if ("Strong".equals(spec)) {
            return new StrongPasswordEncryptor();
        } else if ("RFC2307MD5".equals(spec)) {
            return new RFC2307MD5PasswordEncryptor();
        } else if ("RFC2307SMD5".equals(spec)) {
            return new RFC2307SMD5PasswordEncryptor();
        } else if ("RFC2307SHA".equals(spec)) {
            return new RFC2307SHAPasswordEncryptor();
        } else if ("RFC2307SSHA".equals(spec)) {
            return new RFC2307SSHAPasswordEncryptor();
        } else if (spec.startsWith("Configurable")) {
            final ConfigurablePasswordEncryptor e = new ConfigurablePasswordEncryptor();
            final String[] parts = spec.split(":");
            for (int i = 1; i < parts.length; i++) {
                if ("plainDigest".equals(parts[i])) {
                    e.setPlainDigest(true);
                } else if ("hexadecimal".equals(parts[i]) || "base64".equals(parts[i])) {
                    e.setStringOutputType(parts[i]);
                } else {
                    e.setAlgorithm(parts[i]);
                }
            }
            return e;
        }
        throw new IllegalArgumentException("unknown encryptor spec " + spec);
    }

    static String run(final String[] a) throws Exception {
        final String op = a[0];
        if ("pw-encrypt".equals(op)) {
            return encryptor(a[1]).encryptPassword(text(a[2]));
        } else if ("pw-check".equals(op)) {
            return String.valueOf(encryptor(a[1]).checkPassword(text(a[2]), a[3]));
        } else if ("plain-digest".equals(op)) {
            final Digester d = ("default".equals(a[1]) ? new Digester() : new Digester(a[1]));
            return FtB64.encode(d.digest(FtB64.decode(a[2])));
        } else if ("str-digest".equals(op)) {
            return new StandardStringDigester().digest(text(a[1]));
        } else if ("str-matches".equals(op)) {
            return String.valueOf(new StandardStringDigester().matches(text(a[1]), a[2]));
        } else if ("pooled-digest".equals(op)) {
            final PooledStringDigester d = new PooledStringDigester();
            d.setPoolSize(2);
            return d.digest(text(a[1]));
        } else if ("pooled-matches".equals(op)) {
            final PooledStringDigester d = new PooledStringDigester();
            d.setPoolSize(2);
            return String.valueOf(d.matches(text(a[1]), a[2]));
        } else if ("byte-digest".equals(op)) {
            return FtB64.encode(new StandardByteDigester().digest(FtB64.decode(a[1])));
        } else if ("instance-provider".equals(op)) {
            final StandardStringDigester d = new StandardStringDigester();
            d.setCryptoProvider(new FtDigestRecordingProvider(a[1]));
            return d.digest(text(a[2]));
        } else if ("config-provider".equals(op)) {
            final SimpleStringDigesterConfig c = new SimpleStringDigesterConfig();
            c.setCryptoProvider(new FtDigestRecordingProvider(a[1]));
            final StandardStringDigester d = new StandardStringDigester();
            d.setConfig(c);
            return d.digest(text(a[2]));
        } else if ("profile-digest".equals(op)) {
            final StandardStringDigester d = new StandardStringDigester();
            d.setProfile(a[1]);
            return d.digest(text(a[2]));
        }
        throw new IllegalArgumentException("unknown op " + op);
    }

    public static void main(final String[] args) {
        try {
            System.out.println(run(args));
        } catch (Throwable t) {
            System.err.println("EXCEPTION " + t.getClass().getName() + ": " + t.getMessage());
            System.exit(3);
        }
    }

    private FtDigestHarness() {
    }

}
