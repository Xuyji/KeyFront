package media.drm.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.EllipticCurve;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Thin, misuse-resistant wrappers over the JDK's crypto providers. */
public final class Crypto {
    public static final String EC_SIG = "SHA256withECDSA";
    public static final String ED_SIG = "Ed25519";

    private static final SecureRandom RNG = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder UNB64 = Base64.getUrlDecoder();
    private static final EllipticCurve P256 = ((ECPublicKey) generate("EC").getPublic()).getParams().getCurve();

    private Crypto() {}

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static String b64(byte[] b) {
        return B64.encodeToString(b);
    }

    public static byte[] unb64(String s) {
        if (s == null) throw new CryptoException("missing base64url value", null);
        try {
            return UNB64.decode(s);
        } catch (IllegalArgumentException e) {
            throw new CryptoException("bad base64url", e);
        }
    }

    public static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("SHA-256", e);
        }
    }

    public static byte[] hmac(String alg, byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance(alg);
            m.init(new SecretKeySpec(key, alg));
            return m.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new CryptoException(alg, e);
        }
    }

    /** RFC 5869 HKDF with HMAC-SHA256. */
    public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int len) {
        byte[] prk = hmac("HmacSHA256", salt.length == 0 ? new byte[32] : salt, ikm);
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        for (int i = 1, off = 0; off < len; i++) {
            byte[] in = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, in, 0, t.length);
            System.arraycopy(info, 0, in, t.length, info.length);
            in[in.length - 1] = (byte) i;
            t = hmac("HmacSHA256", prk, in);
            int n = Math.min(t.length, len - off);
            System.arraycopy(t, 0, out, off, n);
            off += n;
        }
        return out;
    }

    /** AES-GCM with a fresh 96-bit IV. Output: IV || ciphertext || tag. */
    public static byte[] seal(byte[] key, byte[] plain, byte[] aad) {
        byte[] iv = random(12);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad);
            byte[] ct = c.doFinal(plain);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new CryptoException("seal", e);
        }
    }

    public static byte[] open(byte[] key, byte[] sealed, byte[] aad) {
        if (sealed.length < 12 + 16) throw new CryptoException("sealed blob too short", null);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, sealed, 0, 12));
            c.updateAAD(aad);
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("open failed: wrong key or tampered data", e);
        }
    }

    /** AES-CTR, the cipher of the CENC 'cenc' protection scheme (ISO/IEC 23001-7). */
    public static byte[] aesCtr(byte[] key, byte[] iv16, byte[] data) {
        try {
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv16));
            return c.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("aes-ctr", e);
        }
    }

    /** "EC" gives a P-256 key pair, "Ed25519" an Ed25519 one. */
    public static KeyPair generate(String alg) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
            if (alg.equals("EC")) g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("keygen " + alg, e);
        }
    }

    public static byte[] sign(String alg, PrivateKey key, byte[] data) {
        try {
            Signature s = Signature.getInstance(alg);
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("sign", e);
        }
    }

    public static boolean verify(String alg, PublicKey key, byte[] data, byte[] sig) {
        try {
            Signature s = Signature.getInstance(alg);
            s.initVerify(key);
            s.update(data);
            return s.verify(sig);
        } catch (SignatureException | InvalidKeyException e) {
            return false; // malformed signature or wrong key type: not a valid signature
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("verify", e);
        }
    }

    /** Parses an X.509 SubjectPublicKeyInfo and accepts only P-256 keys. */
    public static PublicKey ecPublicKey(byte[] x509) {
        PublicKey k;
        try {
            k = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(x509));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("bad public key", e);
        }
        if (!(k instanceof ECPublicKey ec) || !ec.getParams().getCurve().equals(P256)) {
            throw new CryptoException("not a P-256 key", null);
        }
        return k;
    }

    public static byte[] ecdh(PrivateKey mine, PublicKey theirs) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(mine);
            ka.doPhase(theirs, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("ecdh", e);
        }
    }

    /** Stable id of a public key: base64url(SHA-256(SubjectPublicKeyInfo)). */
    public static String thumbprint(PublicKey k) {
        return b64(sha256(k.getEncoded()));
    }
}
