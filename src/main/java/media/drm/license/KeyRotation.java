package media.drm.license;

import media.drm.crypto.KeyVault;
import media.drm.store.Db;

/** Re-wraps every content key still under an old KEK. Safe to re-run: it only touches stale rows. */
public final class KeyRotation {
    private KeyRotation() {}

    public static int rewrapAll(Db db, KeyVault vault) {
        int current = vault.currentVersion();
        var stale = db.query("SELECT kid, kek_version, wrapped FROM content_keys WHERE kek_version < ?",
                rs -> new Object[]{rs.getString(1), new KeyVault.Wrapped(rs.getInt(2), rs.getBytes(3))}, current);
        int n = 0;
        for (Object[] row : stale) {
            String kid = (String) row[0];
            KeyVault.Wrapped old = (KeyVault.Wrapped) row[1];
            KeyVault.Wrapped fresh = vault.rewrap(kid, old);
            // Compare-and-set on the old version so a concurrent run cannot clobber a newer wrap.
            n += db.update("UPDATE content_keys SET kek_version = ?, wrapped = ? WHERE kid = ? AND kek_version = ?",
                    fresh.kekVersion(), fresh.blob(), kid, old.kekVersion());
        }
        return n;
    }
}
