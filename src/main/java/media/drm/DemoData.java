package media.drm;

import media.drm.crypto.Crypto;
import media.drm.crypto.KeyVault;

/** Seeds a small, made-up catalog and accounts. */
public final class DemoData {
    public static final String SHOW = "title-show-001";   // subscription series, UHD/HD/SD/audio
    public static final String FILM = "title-film-002";   // 48 h rental
    public static final String SONG = "title-song-003";   // music, US only

    private DemoData() {}

    public static void seed(Platform p) {
        long now = p.now();
        p.db.update("INSERT INTO products VALUES ('video_plus', 'Video subscription'), ('music', 'Music subscription')");
        title(p, SHOW, "video_plus", null, "US", "CA", "GB");
        title(p, FILM, "video_plus", 48, "US", "CA");
        title(p, SONG, "music", null, "US");
        for (String track : new String[]{"UHD", "HD", "SD", "AUDIO"}) addKey(p, SHOW, track);
        for (String track : new String[]{"HD", "SD", "AUDIO"}) addKey(p, FILM, track);
        addKey(p, SONG, "AUDIO");

        user(p, "alice", "US", 2);
        subscribe(p, "alice", "video_plus", now + 30 * 86400L);
        user(p, "bob", "CA", 2);
        p.db.update("INSERT INTO purchases VALUES ('bob', ?, 'RENT', ?)", FILM, now);
    }

    public static void title(Platform p, String titleId, String product, Integer rentalHours, String... territories) {
        p.db.update("INSERT INTO titles VALUES (?, ?, ?)", titleId, product, rentalHours);
        for (String c : territories) p.db.update("INSERT INTO title_territories VALUES (?, ?)", titleId, c);
    }

    /** Generates a 128-bit content key, stores it wrapped, and returns its 128-bit key id (base64url). */
    public static String addKey(Platform p, String titleId, String track) {
        String kid = Crypto.b64(Crypto.random(16));
        KeyVault.Wrapped w = p.vault.wrap(kid, Crypto.random(16));
        p.db.update("INSERT INTO content_keys VALUES (?, ?, ?, ?, ?)", kid, titleId, track, w.kekVersion(), w.blob());
        return kid;
    }

    public static void user(Platform p, String userId, String country, int maxStreams) {
        p.db.update("INSERT INTO users VALUES (?, ?, ?)", userId, country, maxStreams);
    }

    public static void subscribe(Platform p, String userId, String product, long expiresAt) {
        p.db.update("INSERT INTO subscriptions VALUES (?, ?, ?)", userId, product, expiresAt);
    }

    /** What the packager would do with a content key: CENC 'cenc' (AES-CTR) on one sample. */
    public static byte[] packagerKey(Platform p, String kid) {
        return p.db.one("SELECT kek_version, wrapped FROM content_keys WHERE kid = ?",
                rs -> p.vault.unwrap(kid, new KeyVault.Wrapped(rs.getInt(1), rs.getBytes(2))), kid);
    }
}
