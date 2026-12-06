package media.drm.license;

import media.drm.ApiException;
import media.drm.crypto.KeyVault;
import media.drm.store.Db;

import java.util.List;

/** Answers "may this user play this title, and until when?" from the relational store. */
public final class Entitlements {
    public static final long BUY_FOREVER = Long.MAX_VALUE;

    /** @param rightsExpireAt when the user's right to play ends (subscription end, rental end, or never) */
    public record Rights(long rightsExpireAt, int maxStreams) {}

    public record ContentKey(String kid, String track, KeyVault.Wrapped wrapped) {}

    private record Row(String country, int maxStreams, Long subExpires, String kind, Long purchasedAt,
                       Integer rentalHours, String territory) {}

    private final Db db;

    public Entitlements(Db db) {
        this.db = db;
    }

    public Rights check(String userId, String titleId, long now) {
        // One round trip: the user, the title, and every way the user could hold rights to it.
        Row r = db.one("""
                SELECT u.country, u.max_streams, s.expires_at, p.kind, p.purchased_at, t.rental_hours, tt.country AS territory
                FROM users u
                JOIN titles t ON t.title_id = ?
                LEFT JOIN subscriptions s ON s.user_id = u.user_id AND s.product_id = t.product_id
                LEFT JOIN purchases p ON p.user_id = u.user_id AND p.title_id = t.title_id
                LEFT JOIN title_territories tt ON tt.title_id = t.title_id AND tt.country = u.country
                WHERE u.user_id = ?""",
                rs -> new Row(rs.getString(1), rs.getInt(2), (Long) rs.getObject(3), rs.getString(4),
                        (Long) rs.getObject(5), (Integer) rs.getObject(6), rs.getString(7)),
                titleId, userId);
        if (r == null) throw new ApiException(404, "unknown_title", "no such title or user");
        if (r.territory() == null) {
            throw new ApiException(451, "not_in_territory", "title is not licensed in " + r.country());
        }
        long until = -1;
        if (r.subExpires() != null && r.subExpires() > now) until = r.subExpires();
        if ("BUY".equals(r.kind())) until = BUY_FOREVER;
        if ("RENT".equals(r.kind()) && r.rentalHours() != null) {
            long rentalEnd = r.purchasedAt() + r.rentalHours() * 3600L;
            if (rentalEnd > now) until = Math.max(until, rentalEnd);
        }
        if (until < 0) throw new ApiException(403, "not_entitled", "no active subscription, purchase or rental");
        return new Rights(until, r.maxStreams());
    }

    public List<ContentKey> keys(String titleId) {
        return db.query("SELECT kid, track, kek_version, wrapped FROM content_keys WHERE title_id = ? ORDER BY kid",
                rs -> new ContentKey(rs.getString(1), rs.getString(2),
                        new KeyVault.Wrapped(rs.getInt(3), rs.getBytes(4))), titleId);
    }
}
