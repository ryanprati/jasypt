package ftrun4spring;

import java.math.BigDecimal;
import java.math.BigInteger;

import org.jasypt.contrib.org.apache.commons.codec_1_3.binary.Base64;
import org.jasypt.digest.ByteDigester;
import org.jasypt.digest.StringDigester;
import org.jasypt.encryption.BigDecimalEncryptor;
import org.jasypt.encryption.BigIntegerEncryptor;
import org.jasypt.encryption.ByteEncryptor;
import org.jasypt.encryption.StringEncryptor;
import org.springframework.context.support.FileSystemXmlApplicationContext;

/**
 * Loads a real Spring XML application context (file path, first argument)
 * that uses the jasypt encryption namespace, and runs operations on its beans.
 *
 * Each further argument is "op|beanId|value[|value2]", one stdout line per op:
 *   encrypt|id|text        -> ciphertext of a StringEncryptor bean
 *   decrypt|id|ciphertext  -> plaintext
 *   roundtrip|id|text      -> decrypt(encrypt(text)) of a String/Byte/BigDecimal/BigInteger encryptor
 *   digest|id|text         -> StringDigester digest (or base64 of a ByteDigester digest)
 *   matches|id|text|digest -> true/false
 *   class|id|-             -> class name of the bean
 *
 * Context startup or operation failures: "EXCEPTION <class>: <message>" (whole
 * cause chain, " <- " separated) on stderr, exit code 3.
 */
public final class FtSpringHarness {

    public static void main(final String[] args) {
        FileSystemXmlApplicationContext ctx = null;
        try {
            ctx = new FileSystemXmlApplicationContext("file:" + args[0]);
            System.out.println("STARTED " + ctx.getBeanDefinitionCount());
            for (int i = 1; i < args.length; i++) {
                final String[] p = args[i].split("\\|", -1);
                final String op = p[0];
                final Object bean = ctx.getBean(p[1]);
                final String v = p.length > 2 ? p[2] : null;
                String result;
                if ("encrypt".equals(op)) {
                    result = ((StringEncryptor) bean).encrypt(v);
                } else if ("decrypt".equals(op)) {
                    result = ((StringEncryptor) bean).decrypt(v);
                } else if ("roundtrip".equals(op)) {
                    if (bean instanceof StringEncryptor) {
                        final StringEncryptor e = (StringEncryptor) bean;
                        result = e.decrypt(e.encrypt(v));
                    } else if (bean instanceof ByteEncryptor) {
                        final ByteEncryptor e = (ByteEncryptor) bean;
                        result = new String(e.decrypt(e.encrypt(v.getBytes("UTF-8"))), "UTF-8");
                    } else if (bean instanceof BigDecimalEncryptor) {
                        final BigDecimalEncryptor e = (BigDecimalEncryptor) bean;
                        result = e.decrypt(e.encrypt(new BigDecimal(v))).toString();
                    } else if (bean instanceof BigIntegerEncryptor) {
                        final BigIntegerEncryptor e = (BigIntegerEncryptor) bean;
                        result = e.decrypt(e.encrypt(new BigInteger(v))).toString();
                    } else {
                        throw new IllegalArgumentException("not an encryptor: " + bean.getClass());
                    }
                } else if ("digest".equals(op)) {
                    if (bean instanceof StringDigester) {
                        result = ((StringDigester) bean).digest(v);
                    } else {
                        result = new String(Base64.encodeBase64(
                                ((ByteDigester) bean).digest(v.getBytes("UTF-8"))), "US-ASCII");
                    }
                } else if ("matches".equals(op)) {
                    result = String.valueOf(((StringDigester) bean).matches(v, p[3]));
                } else if ("class".equals(op)) {
                    result = bean.getClass().getName();
                } else {
                    throw new IllegalArgumentException("unknown op " + op);
                }
                System.out.println(op + " " + p[1] + " => " + result);
            }
            System.out.flush();
        } catch (Throwable t) {
            final StringBuilder sb = new StringBuilder("EXCEPTION ");
            Throwable c = t;
            boolean first = true;
            while (c != null) {
                if (!first) {
                    sb.append(" <- ");
                }
                sb.append(c.getClass().getName()).append(": ").append(c.getMessage());
                first = false;
                c = c.getCause() == c ? null : c.getCause();
            }
            System.err.println(sb.toString());
            System.exit(3);
        } finally {
            if (ctx != null) {
                ctx.close();
            }
        }
    }

    private FtSpringHarness() {
    }

}
