package ftrun4;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * Drives the default fallbacks of the Spring Security / Acegi password
 * encoders of the integration modules (no encryptor/digester configured).
 * Uses reflection only, so one compiled harness serves every module (it runs
 * with the module jar and its Maven dependencies on the classpath).
 *
 *   digest-encode <encoderClass> <raw>
 *       new PasswordEncoder() (fallback BasicPasswordEncryptor):
 *       prints "fallback=<class>" and "encoded=<value>" and
 *       "valid=<isPasswordValid/matches(raw, encoded)>"
 *   digest-valid <encoderClass> <raw> <encoded>
 *       prints "valid=<...>"
 *   pbe-encode <encoderClass> <raw> <fallbackPassword>
 *       new PBEPasswordEncoder(): lets the encoder create its fallback
 *       BasicTextEncryptor (private checkInitialization()), gives that fallback
 *       a password (it is created without one) and encodes through the
 *       encoder's public API; prints "fallback=", "encoded=" and "valid=".
 *
 * Failures: "EXCEPTION <class>: <message>" on stderr, exit code 3.
 */
public final class FtSecurityHarness {

    public static void main(final String[] args) {
        try {
            final String op = args[0];
            final Class<?> cls = Class.forName(args[1]);
            final Object encoder = cls.newInstance();
            final String raw = args[2];
            if ("digest-encode".equals(op)) {
                final String encoded = encode(encoder, raw);
                System.out.println("fallback=" + fieldClass(encoder, "passwordEncryptor"));
                System.out.println("encoded=" + encoded);
                System.out.println("valid=" + valid(encoder, encoded, raw));
            } else if ("digest-valid".equals(op)) {
                System.out.println("valid=" + valid(encoder, args[3], raw));
            } else if ("pbe-encode".equals(op)) {
                final Method init = cls.getDeclaredMethod("checkInitialization");
                init.setAccessible(true);
                init.invoke(encoder);
                final Field f = cls.getDeclaredField("textEncryptor");
                f.setAccessible(true);
                final Object fallback = f.get(encoder);
                fallback.getClass().getMethod("setPassword", String.class).invoke(fallback, args[3]);
                System.out.println("fallback=" + fallback.getClass().getName());
                final String encoded = encode(encoder, raw);
                System.out.println("encoded=" + encoded);
                System.out.println("valid=" + valid(encoder, encoded, raw));
            } else {
                throw new IllegalArgumentException("unknown op " + op);
            }
        } catch (Throwable t) {
            Throwable c = t;
            if (c instanceof java.lang.reflect.InvocationTargetException && c.getCause() != null) {
                c = c.getCause();
            }
            System.err.println("EXCEPTION " + c.getClass().getName() + ": " + c.getMessage());
            System.exit(3);
        }
    }

    private static String fieldClass(final Object encoder, final String name) throws Exception {
        final Field f = encoder.getClass().getDeclaredField(name);
        f.setAccessible(true);
        final Object v = f.get(encoder);
        return v == null ? "null" : v.getClass().getName();
    }

    private static String encode(final Object encoder, final String raw) throws Throwable {
        try {
            try {
                return (String) encoder.getClass()
                        .getMethod("encodePassword", String.class, Object.class)
                        .invoke(encoder, raw, null);
            } catch (NoSuchMethodException e) {
                return (String) encoder.getClass()
                        .getMethod("encode", CharSequence.class).invoke(encoder, raw);
            }
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static boolean valid(final Object encoder, final String encoded, final String raw)
            throws Throwable {
        try {
            try {
                return ((Boolean) encoder.getClass()
                        .getMethod("isPasswordValid", String.class, String.class, Object.class)
                        .invoke(encoder, encoded, raw, null)).booleanValue();
            } catch (NoSuchMethodException e) {
                return ((Boolean) encoder.getClass()
                        .getMethod("matches", CharSequence.class, String.class)
                        .invoke(encoder, raw, encoded)).booleanValue();
            }
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private FtSecurityHarness() {
    }

}
