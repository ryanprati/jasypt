package ftrun3;

/** Base64 helpers (JDK 8 java.util.Base64; null/"" decode to an empty array). */
final class FtB64 {

    static byte[] decode(final String s) {
        if (s == null || s.length() == 0) {
            return new byte[0];
        }
        return java.util.Base64.getDecoder().decode(s);
    }

    static String encode(final byte[] b) {
        return java.util.Base64.getEncoder().encodeToString(b);
    }

    private FtB64() {
    }

}
