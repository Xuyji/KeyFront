package media.drm.auth;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import media.drm.ApiException;
import media.drm.Throttle;
import media.drm.crypto.Crypto;
import media.drm.crypto.CryptoException;

import java.io.IOException;
import java.security.KeyPair;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Signed access tokens (compact JWS, EdDSA/Ed25519). A license token carries a confirmation claim
 * {@code jkt}, the thumbprint of the device's signing key (as in DPoP, RFC 9449), so a stolen token
 * is useless without that device's private key. The algorithm is pinned (no "alg" confusion), the
 * key id selects among rotated signing keys, and revoked token ids are kept until they expire.
 */
public final class TokenService {
    public static final String ISSUER = "keyfront";

    public record Claims(String iss, String sub, String did, String jkt, String scope, long iat, long exp, String jti) {}

    private static final ObjectMapper JSON = new ObjectMapper().setSerializationInclusion(JsonInclude.Include.NON_NULL);

    private final Map<String, KeyPair> keys = new ConcurrentHashMap<>();
    private final Map<String, Long> revoked = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Throttle sweep = new Throttle(60);
    private volatile String currentKid;

    public TokenService(Clock clock) {
        this.clock = clock;
        rotate();
    }

    /** Starts signing with a new key. Tokens signed by older keys stay valid until they expire. */
    public synchronized String rotate() {
        String kid = "k" + (keys.size() + 1);
        keys.put(kid, Crypto.generate("Ed25519"));
        currentKid = kid;
        return kid;
    }

    public String issue(String sub, String deviceId, String jkt, String scope, long ttlSec) {
        long now = now();
        String kid = currentKid;
        Claims c = new Claims(ISSUER, sub, deviceId, jkt, scope, now, now + ttlSec, Crypto.b64(Crypto.random(12)));
        String signingInput = Crypto.b64(json(Map.of("alg", "EdDSA", "typ", "JWT", "kid", kid))) + "." + Crypto.b64(json(c));
        return signingInput + "." + Crypto.b64(Crypto.sign(Crypto.ED_SIG, keys.get(kid).getPrivate(), Crypto.utf8(signingInput)));
    }

    public Claims verify(String token, String requiredScope) {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3) throw unauthorized("malformed token");
        try {
            JsonNode header = JSON.readTree(Crypto.unb64(parts[0]));
            if (!"EdDSA".equals(header.path("alg").asText())) throw unauthorized("unsupported alg");
            KeyPair kp = keys.get(header.path("kid").asText());
            if (kp == null) throw unauthorized("unknown key id");
            if (!Crypto.verify(Crypto.ED_SIG, kp.getPublic(), Crypto.utf8(parts[0] + "." + parts[1]), Crypto.unb64(parts[2]))) {
                throw unauthorized("bad signature");
            }
            Claims c = JSON.readValue(Crypto.unb64(parts[1]), Claims.class);
            if (!ISSUER.equals(c.iss())) throw unauthorized("wrong issuer");
            if (c.exp() <= now()) throw unauthorized("token expired");
            if (revoked.containsKey(c.jti())) throw unauthorized("token revoked");
            if (!requiredScope.equals(c.scope())) throw new ApiException(403, "wrong_scope", "token scope is " + c.scope());
            return c;
        } catch (IOException | CryptoException e) {
            throw unauthorized("malformed token");
        }
    }

    public void revoke(Claims c) {
        long now = now();
        if (sweep.tryAcquire(now)) revoked.values().removeIf(exp -> exp <= now);
        revoked.put(c.jti(), c.exp());
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    private static byte[] json(Object o) {
        try {
            return JSON.writeValueAsBytes(o);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ApiException unauthorized(String why) {
        return new ApiException(401, "invalid_token", why);
    }
}
