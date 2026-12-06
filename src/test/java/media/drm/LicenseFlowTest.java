package media.drm;

import media.drm.client.DeviceClient;
import media.drm.client.DeviceClient.Resp;
import media.drm.device.DeviceCa;
import media.drm.device.PairingService;
import media.drm.license.KeyRotation;
import media.drm.license.LicenseService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** End-to-end tests through the real HTTP API. */
class LicenseFlowTest {
    private final MutableClock clock = new MutableClock();
    private final DeviceCa factory = DeviceCa.create();
    private final HttpClient http = HttpClient.newHttpClient();
    private Platform p;
    private String aliceAccount;

    @BeforeEach
    void start() {
        p = Platform.start(0, factory.publicKey(), clock);
        DemoData.seed(p);
        aliceAccount = p.tokens.issue("alice", null, null, "account", 3600);
    }

    @AfterEach
    void stop() {
        p.close();
    }

    private DeviceClient device(String id, int level) {
        DeviceClient d = DeviceClient.manufacture(factory, id, "model-x", level, p.baseUri(), http, clock);
        assertEquals(200, d.register().status());
        return d;
    }

    private DeviceClient paired(String id, int level) {
        DeviceClient d = device(id, level);
        d.pairWith(aliceAccount);
        return d;
    }

    private static List<String> tracks(Resp r) {
        List<String> t = new ArrayList<>();
        r.body().at("/policy/tracks").forEach(n -> t.add(n.asText()));
        return t;
    }

    @Test
    void sealedLicenseOpensOnlyOnTheRequestingDevice() {
        DeviceClient tv = paired("tv-1", 1);
        Resp r = tv.requestLicense("sealed", DemoData.SHOW);
        assertEquals(200, r.status());
        assertEquals(4, r.body().get("keys").size());
        for (int i = 0; i < 4; i++) {
            var k = r.body().get("keys").get(i);
            assertFalse(k.has("k"), "sealed license must not carry clear keys");
            assertArrayEquals(DemoData.packagerKey(p, k.get("kid").asText()), tv.contentKey(r.body(), i));
        }
        DeviceClient other = device("tv-2", 1);
        assertThrows(RuntimeException.class, () -> other.contentKey(r.body(), 0));
    }

    @Test
    void outputPolicyFollowsDeviceSecurityLevelAndDrm() {
        assertEquals(4, tracks(paired("l1", 1).requestLicense("sealed", DemoData.SHOW)).size());
        assertFalse(tracks(paired("l2", 2).requestLicense("sealed", DemoData.SHOW)).contains("UHD"));
        // Clear Key carries keys in the clear, so even an L1 device only gets SD and audio
        p.leases.release("alice", "l1");
        p.leases.release("alice", "l2");
        List<String> ck = tracks(paired("l1b", 1).requestLicense("clearkey", DemoData.SHOW));
        assertTrue(ck.containsAll(List.of("SD", "AUDIO")) && ck.size() == 2, ck.toString());
    }

    @Test
    void playerCanAskForSpecificKids() {
        DeviceClient tv = paired("tv-1", 1);
        String kid = tv.requestLicense("sealed", DemoData.SHOW).body().at("/keys/0/kid").asText();
        Resp one = tv.send(tv.licenseRequest("sealed", DemoData.SHOW, List.of(kid), tv.accessToken));
        assertEquals(1, one.body().get("keys").size());
        assertEquals(kid, one.body().at("/keys/0/kid").asText());
    }

    @Test
    void pairingLocksAfterFiveWrongCodesAndIsSingleUse() {
        DeviceClient tv = device("tv-1", 1);
        Resp start = tv.startPairing();
        String id = start.body().get("pairingId").asText();
        String right = tv.currentCode(start.body());
        String wrong = right.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < PairingService.MAX_ATTEMPTS; i++) {
            assertEquals(401, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount, id, wrong).status());
        }
        assertEquals(429, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount, id, right).status());
        assertEquals(404, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount, id, right).status());

        Resp again = tv.startPairing();
        String id2 = again.body().get("pairingId").asText();
        assertEquals(409, tv.completePairing(id2).status(), "not confirmed yet");
        assertEquals(200, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount, id2, tv.currentCode(again.body())).status());
        assertEquals(403, device("tv-2", 1).completePairing(id2).status(), "another device cannot claim the pairing");
        assertEquals(200, tv.completePairing(id2).status());
        assertEquals(404, tv.completePairing(id2).status());
    }

    @Test
    void pairingExpires() {
        DeviceClient tv = device("tv-1", 1);
        Resp start = tv.startPairing();
        clock.advanceSeconds(PairingService.TTL_SEC);
        assertEquals(404, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount,
                start.body().get("pairingId").asText(), tv.currentCode(start.body())).status());
    }

    @Test
    void expiredDeviceCertificatesAreRejected() {
        DeviceClient late = DeviceClient.manufacture(factory, "tv-old", "m", 1, p.baseUri(), http, clock, p.now() - 1);
        assertEquals("device_cert_expired", late.register().error());

        DeviceClient tv = DeviceClient.manufacture(factory, "tv-1", "m", 1, p.baseUri(), http, clock, p.now() + 60);
        assertEquals(200, tv.register().status());
        tv.pairWith(aliceAccount);
        assertEquals(200, tv.requestLicense("sealed", DemoData.SHOW).status());
        clock.advanceSeconds(60);
        assertEquals("device_cert_expired", tv.requestLicense("sealed", DemoData.SHOW).error());
    }

    @Test
    void startingANewPairingCancelsTheOldOne() {
        DeviceClient tv = device("tv-1", 1);
        Resp first = tv.startPairing();
        Resp second = tv.startPairing();
        assertEquals(404, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount,
                first.body().get("pairingId").asText(), tv.currentCode(first.body())).status());
        assertEquals(200, DeviceClient.confirmPairing(p.baseUri(), http, aliceAccount,
                second.body().get("pairingId").asText(), tv.currentCode(second.body())).status());
    }

    @Test
    void deniedRequestsAreAuditedOnTheTokensAccount() {
        DeviceClient tv = paired("tv-1", 1);
        DeviceClient laptop = paired("laptop-1", 3);
        HttpRequest req = tv.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken);
        tv.send(req);
        tv.send(req);                                                                              // replay
        laptop.send(laptop.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken));   // stolen token
        p.devices.revoke("tv-1");
        tv.requestLicense("sealed", DemoData.SHOW);                                               // revoked
        List<String> log = new ArrayList<>();
        p.audit.byUserDay("alice", media.drm.license.AuditLog.day(p.now()))
                .forEach(e -> log.add(e.deviceId() + " " + e.outcome() + " " + e.detail()));
        assertEquals(List.of("tv-1 denied device_revoked", "laptop-1 denied token_not_bound",
                "tv-1 denied replayed_request"), log.subList(0, 3));
        assertEquals("tv-1 issued", log.get(3).substring(0, 11));
    }

    @Test
    void forgedCertificatesAndChangedKeysAreRejected() {
        DeviceClient forged = DeviceClient.manufacture(DeviceCa.create(), "tv-x", "m", 1, p.baseUri(), http, clock);
        assertEquals(401, forged.register().status());
        device("tv-1", 1);
        DeviceClient clone = DeviceClient.manufacture(factory, "tv-1", "m", 1, p.baseUri(), http, clock);
        assertEquals(409, clone.register().status(), "same id, different keys");
    }

    @Test
    void replayStaleAndRetargetedRequestsAreRejected() {
        DeviceClient tv = paired("tv-1", 1);
        HttpRequest req = tv.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken);
        assertEquals(200, tv.send(req).status());
        assertEquals("replayed_request", tv.send(req).error());

        HttpRequest retarget = HttpRequest.newBuilder(tv.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken), (k, v) -> true)
                .uri(URI.create(p.baseUri() + "/v1/license/sealed?title=" + DemoData.FILM)).build();
        assertEquals("invalid_proof", tv.send(retarget).error());

        HttpRequest stale = tv.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken);
        clock.advanceSeconds(120);
        assertEquals("invalid_proof", tv.send(stale).error());
    }

    @Test
    void tokensAreBoundToTheirDevice() {
        DeviceClient tv = paired("tv-1", 1);
        DeviceClient laptop = paired("laptop-1", 3);
        assertEquals("token_not_bound", laptop.send(laptop.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken)).error());
        assertEquals("wrong_scope", tv.send(tv.licenseRequest("sealed", DemoData.SHOW, List.of(), aliceAccount)).error());
        clock.advanceSeconds(3600);
        assertEquals("invalid_token", tv.requestLicense("sealed", DemoData.SHOW).error(), "expired");
    }

    @Test
    void repairingMovesADeviceToItsNewOwner() {
        DeviceClient tv = paired("tv-1", 1);
        String aliceToken = tv.accessToken;
        tv.pairWith(p.tokens.issue("bob", null, null, "account", 3600));
        assertEquals("token_not_bound", tv.send(tv.licenseRequest("sealed", DemoData.FILM, List.of(), aliceToken)).error());
        assertEquals(200, tv.requestLicense("sealed", DemoData.FILM).status());
    }

    @Test
    void streamLimitAndLeaseExpiry() {
        assertEquals(200, paired("d1", 1).requestLicense("sealed", DemoData.SHOW).status());
        DeviceClient d2 = paired("d2", 1);
        assertEquals(200, d2.requestLicense("sealed", DemoData.SHOW).status());
        assertEquals(200, d2.requestLicense("sealed", DemoData.SHOW).status(), "renewal keeps its own slot");
        DeviceClient d3 = paired("d3", 1);
        assertEquals("too_many_streams", d3.requestLicense("sealed", DemoData.SHOW).error());
        clock.advanceSeconds(LicenseService.LEASE_TTL_SEC);
        assertEquals(200, d3.requestLicense("sealed", DemoData.SHOW).status());
    }

    @Test
    void entitlementsTerritoryAndExpiry() {
        DeviceClient bobTv = device("bob-tv", 1);
        bobTv.pairWith(p.tokens.issue("bob", null, null, "account", 3600));
        assertEquals(403, bobTv.requestLicense("sealed", DemoData.SHOW).status());
        assertEquals(451, bobTv.requestLicense("sealed", DemoData.SONG).status());
        Resp rental = bobTv.requestLicense("sealed", DemoData.FILM);
        assertEquals(200, rental.status());
        assertEquals(p.now() + LicenseService.LICENSE_TTL_SEC, rental.body().at("/policy/expiresAt").asLong(),
                "48 h rental, license capped at 24 h and renewed");
        p.db.update("UPDATE purchases SET purchased_at = ? WHERE user_id = 'bob'", p.now() - 47 * 3600);
        assertEquals(p.now() + 3600, bobTv.requestLicense("sealed", DemoData.FILM).body().at("/policy/expiresAt").asLong(),
                "license ends with the rental");
        assertEquals(404, bobTv.requestLicense("sealed", "no-such-title").status());

        p.db.update("UPDATE subscriptions SET expires_at = ? WHERE user_id = 'alice'", p.now() + 10);
        DeviceClient tv = paired("tv-1", 1);
        assertEquals(p.now() + 10, tv.requestLicense("sealed", DemoData.SHOW).body().at("/policy/expiresAt").asLong());
        clock.advanceSeconds(10);
        assertEquals("not_entitled", tv.requestLicense("sealed", DemoData.SHOW).error());
    }

    @Test
    void revokedDevicesAreLockedOut() {
        DeviceClient tv = paired("tv-1", 1);
        Resp revoke = tv.send(HttpRequest.newBuilder(p.baseUri().resolve("/v1/devices/tv-1/revoke"))
                .header("Authorization", "Bearer " + p.tokens.issue("bob", null, null, "account", 60))
                .POST(HttpRequest.BodyPublishers.noBody()).build());
        assertEquals(404, revoke.status(), "only the owner can revoke");
        revoke = tv.send(HttpRequest.newBuilder(p.baseUri().resolve("/v1/devices/tv-1/revoke"))
                .header("Authorization", "Bearer " + aliceAccount)
                .POST(HttpRequest.BodyPublishers.noBody()).build());
        assertEquals(200, revoke.status());
        assertEquals("device_revoked", tv.requestLicense("sealed", DemoData.SHOW).error());
    }

    @Test
    void keyRotationRewrapsWithoutChangingContentKeys() {
        DeviceClient tv = paired("tv-1", 1);
        var before = tv.requestLicense("sealed", DemoData.SHOW).body();
        p.vault.rotate();
        assertEquals(8, KeyRotation.rewrapAll(p.db, p.vault));
        assertEquals(0, KeyRotation.rewrapAll(p.db, p.vault), "idempotent");
        var after = tv.requestLicense("sealed", DemoData.SHOW).body();
        for (int i = 0; i < before.get("keys").size(); i++) assertArrayEquals(tv.contentKey(before, i), tv.contentKey(after, i));
    }

    @Test
    void malformedRequestsGetProblemResponses() {
        DeviceClient tv = paired("tv-1", 1);
        assertEquals(404, tv.requestLicense("playready", DemoData.SHOW).status());
        Resp big = tv.send(tv.signed("POST", "/v1/license/sealed?title=" + DemoData.SHOW, new byte[70_000], tv.accessToken));
        assertEquals(413, big.status());
        Resp junk = tv.send(tv.signed("POST", "/v1/license/sealed?title=" + DemoData.SHOW, "{\"kids\":\"x\"}".getBytes(), tv.accessToken));
        assertEquals(400, junk.status());
        assertEquals("urn:keyfront:error:bad_request", junk.body().get("type").asText());
    }

    @Test
    void metricsArePrometheusText() throws Exception {
        paired("tv-1", 1).requestLicense("sealed", DemoData.SHOW);
        var r = http.send(HttpRequest.newBuilder(p.baseUri().resolve("/metrics")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("keyfront_requests_total{route=\"license\",status=\"200\"} 1"), r.body());
    }
}
