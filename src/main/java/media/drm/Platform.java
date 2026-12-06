package media.drm;

import media.drm.auth.ProofVerifier;
import media.drm.auth.TokenService;
import media.drm.crypto.KeyVault;
import media.drm.device.DeviceRegistry;
import media.drm.device.PairingService;
import media.drm.http.HttpApi;
import media.drm.http.Metrics;
import media.drm.license.AuditLog;
import media.drm.license.DrmSystem;
import media.drm.license.Entitlements;
import media.drm.license.LicenseService;
import media.drm.license.StreamLeases;
import media.drm.store.Db;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.security.PublicKey;
import java.time.Clock;
import java.util.Map;

/** Wires the services together and starts the HTTP API. */
public final class Platform implements AutoCloseable {
    public final Clock clock;
    public final Db db = Db.inMemory();
    public final KeyVault vault = new KeyVault();
    public final Metrics metrics = new Metrics();
    public final DeviceRegistry devices;
    public final TokenService tokens;
    public final ProofVerifier proofs;
    public final PairingService pairing;
    public final StreamLeases leases = new StreamLeases();
    public final AuditLog audit = new AuditLog.InMemory();
    public final LicenseService licenses;
    public final Map<String, DrmSystem> drms = Map.of("clearkey", new DrmSystem.ClearKey(), "sealed", new DrmSystem.Sealed());
    private final HttpApi http;

    private Platform(int port, PublicKey deviceCaKey, Clock clock) throws IOException {
        this.clock = clock;
        this.devices = new DeviceRegistry(db, deviceCaKey, clock);
        this.tokens = new TokenService(clock);
        this.proofs = new ProofVerifier(clock);
        this.pairing = new PairingService(clock);
        this.licenses = new LicenseService(new Entitlements(db), vault, leases, audit, clock);
        this.http = new HttpApi(this, port);
    }

    /** @param port 0 picks a free port */
    public static Platform start(int port, PublicKey deviceCaKey, Clock clock) {
        try {
            return new Platform(port, deviceCaKey, clock);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public URI baseUri() {
        return URI.create("http://127.0.0.1:" + http.port());
    }

    public long now() {
        return clock.instant().getEpochSecond();
    }

    @Override
    public void close() {
        http.close();
        db.close();
    }
}
