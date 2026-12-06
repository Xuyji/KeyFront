package media.drm.device;

import media.drm.crypto.Crypto;

import java.nio.ByteBuffer;
import java.security.MessageDigest;

/** HOTP (RFC 4226) and TOTP (RFC 6238). */
public final class Otp {
    private static final int[] POW10 = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

    private Otp() {}

    public static int hotp(String hmacAlg, byte[] secret, long counter, int digits) {
        byte[] h = Crypto.hmac(hmacAlg, secret, ByteBuffer.allocate(8).putLong(counter).array());
        int off = h[h.length - 1] & 0x0f;
        int bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
        return bin % POW10[digits];
    }

    public static int totp(String hmacAlg, byte[] secret, long epochSec, int period, int digits) {
        return hotp(hmacAlg, secret, Math.floorDiv(epochSec, period), digits);
    }

    public static String format(int code, int digits) {
        return String.format("%0" + digits + "d", code);
    }

    /**
     * Checks a code against the time steps within +/- window of now, in constant time per step.
     * Returns the matching time step, or -1.
     */
    public static long verify(String hmacAlg, byte[] secret, String code, long now, int period, int digits, int window) {
        if (code == null || code.length() != digits || !code.chars().allMatch(ch -> ch >= '0' && ch <= '9')) return -1;
        long step = Math.floorDiv(now, period);
        long found = -1;
        for (int i = -window; i <= window; i++) {
            String expected = format(hotp(hmacAlg, secret, step + i, digits), digits);
            if (MessageDigest.isEqual(Crypto.utf8(expected), Crypto.utf8(code))) found = step + i;
        }
        return found;
    }
}
