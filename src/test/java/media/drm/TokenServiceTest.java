package media.drm;

import media.drm.auth.TokenService;
import media.drm.crypto.Crypto;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {
    private final MutableClock clock = new MutableClock();
    private final TokenService tokens = new TokenService(clock);

    private static int status(Runnable r) {
        return assertThrows(ApiException.class, r::run).status;
    }

    @Test
    void roundTripsClaims() {
        String t = tokens.issue("alice", "tv-1", "thumb", "license", 60);
        TokenService.Claims c = tokens.verify(t, "license");
        assertEquals("alice", c.sub());
        assertEquals("tv-1", c.did());
        assertEquals("thumb", c.jkt());
    }

    @Test
    void rejectsTamperedPayloadAndAlgNone() {
        String[] parts = tokens.issue("alice", "tv-1", "thumb", "license", 60).split("\\.");
        String evilPayload = Crypto.b64(Crypto.utf8(new String(Crypto.unb64(parts[1])).replace("alice", "mallory")));
        assertEquals(401, status(() -> tokens.verify(parts[0] + "." + evilPayload + "." + parts[2], "license")));
        String none = Crypto.b64(Crypto.utf8("{\"alg\":\"none\",\"kid\":\"k1\"}"));
        assertEquals(401, status(() -> tokens.verify(none + "." + parts[1] + ".", "license")));
        assertEquals(401, status(() -> tokens.verify("not-a-token", "license")));
        assertEquals(401, status(() -> tokens.verify(null, "license")));
    }

    @Test
    void enforcesExpiryRevocationAndScope() {
        String t = tokens.issue("alice", "tv-1", "thumb", "license", 60);
        assertEquals(403, status(() -> tokens.verify(t, "account")));
        tokens.revoke(tokens.verify(t, "license"));
        assertEquals(401, status(() -> tokens.verify(t, "license")));
        String t2 = tokens.issue("alice", "tv-1", "thumb", "license", 60);
        clock.advanceSeconds(60);
        assertEquals(401, status(() -> tokens.verify(t2, "license")));
    }

    @Test
    void tokensFromRotatedKeysStayValid() {
        String old = tokens.issue("alice", "tv-1", "thumb", "license", 60);
        tokens.rotate();
        String fresh = tokens.issue("alice", "tv-1", "thumb", "license", 60);
        assertNotEquals(old.split("\\.")[0], fresh.split("\\.")[0]);
        assertEquals("alice", tokens.verify(old, "license").sub());
        assertEquals("alice", tokens.verify(fresh, "license").sub());
    }
}
