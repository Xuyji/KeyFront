package media.drm;

import media.drm.crypto.Crypto;
import media.drm.crypto.CryptoException;
import media.drm.crypto.KeyVault;
import media.drm.crypto.SealedBox;
import media.drm.device.Otp;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class CryptoTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void hkdfMatchesRfc5869TestCase1() {
        byte[] okm = Crypto.hkdf(HEX.parseHex("0b".repeat(22)), HEX.parseHex("000102030405060708090a0b0c"),
                HEX.parseHex("f0f1f2f3f4f5f6f7f8f9"), 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", HEX.formatHex(okm));
    }

    @Test
    void hotpMatchesRfc4226Vectors() {
        byte[] secret = Crypto.utf8("12345678901234567890");
        int[] expected = {755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489};
        for (int c = 0; c < expected.length; c++) assertEquals(expected[c], Otp.hotp("HmacSHA1", secret, c, 6), "counter " + c);
    }

    @Test
    void totpMatchesRfc6238Vectors() {
        byte[] sha1 = Crypto.utf8("12345678901234567890");
        long[][] v = {{59, 94287082}, {1111111109, 7081804}, {1111111111, 14050471}, {1234567890, 89005924},
                {2000000000, 69279037}, {20000000000L, 65353130}};
        for (long[] t : v) assertEquals(t[1], Otp.totp("HmacSHA1", sha1, t[0], 30, 8), "T=" + t[0]);
        byte[] sha256 = Crypto.utf8("12345678901234567890123456789012");
        assertEquals(46119246, Otp.totp("HmacSHA256", sha256, 59, 30, 8));
        assertEquals(68084774, Otp.totp("HmacSHA256", sha256, 1111111109, 30, 8));
    }

    @Test
    void totpVerifyAcceptsOnlyTheWindowAndWellFormedCodes() {
        byte[] s = Crypto.random(32);
        long now = 1_800_000_000L;
        String prev = Otp.format(Otp.totp("HmacSHA256", s, now - 30, 30, 6), 6);
        String old = Otp.format(Otp.totp("HmacSHA256", s, now - 90, 30, 6), 6);
        assertEquals(now / 30 - 1, Otp.verify("HmacSHA256", s, prev, now, 30, 6, 1));
        if (!old.equals(prev)) assertEquals(-1, Otp.verify("HmacSHA256", s, old, now, 30, 6, 1));
        assertEquals(-1, Otp.verify("HmacSHA256", s, "12345", now, 30, 6, 1));
        assertEquals(-1, Otp.verify("HmacSHA256", s, "12a456", now, 30, 6, 1));
        assertEquals(-1, Otp.verify("HmacSHA256", s, null, now, 30, 6, 1));
    }

    @Test
    void vaultUnwrapsAcrossRotationAndBindsTheKid() {
        KeyVault vault = new KeyVault();
        byte[] key = Crypto.random(16);
        KeyVault.Wrapped w1 = vault.wrap("kid-a", key);
        vault.rotate();
        assertArrayEquals(key, vault.unwrap("kid-a", w1));
        KeyVault.Wrapped w2 = vault.rewrap("kid-a", w1);
        assertEquals(2, w2.kekVersion());
        assertArrayEquals(key, vault.unwrap("kid-a", w2));
        assertThrows(CryptoException.class, () -> vault.unwrap("kid-b", w2), "wrapped key moved to another kid");
        byte[] tampered = w2.blob().clone();
        tampered[20] ^= 1;
        assertThrows(CryptoException.class, () -> vault.unwrap("kid-a", new KeyVault.Wrapped(2, tampered)));
    }

    @Test
    void sealedBoxOpensOnlyOnTheTargetDevice() {
        var device = Crypto.generate("EC");
        var other = Crypto.generate("EC");
        byte[] k1 = Crypto.random(16), k2 = Crypto.random(16);
        SealedBox.Sealed box = SealedBox.seal(device.getPublic(), Map.of("kid-1", k1, "kid-2", k2));
        String ct1 = box.ciphertextByKid().get("kid-1");
        assertArrayEquals(k1, SealedBox.open(device.getPrivate(), box.epk(), "kid-1", ct1));
        assertArrayEquals(k2, SealedBox.open(device.getPrivate(), box.epk(), "kid-2", box.ciphertextByKid().get("kid-2")));
        assertThrows(CryptoException.class, () -> SealedBox.open(other.getPrivate(), box.epk(), "kid-1", ct1));
        assertThrows(CryptoException.class, () -> SealedBox.open(device.getPrivate(), box.epk(), "kid-2", ct1), "moved to another kid");
    }

    @Test
    void onlyP256KeysAreAccepted() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
        byte[] p384 = g.generateKeyPair().getPublic().getEncoded();
        assertThrows(CryptoException.class, () -> Crypto.ecPublicKey(p384));
        assertThrows(CryptoException.class, () -> Crypto.ecPublicKey(new byte[]{1, 2, 3}));
        assertNotNull(Crypto.ecPublicKey(Crypto.generate("EC").getPublic().getEncoded()));
    }
}
