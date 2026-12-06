package media.drm.tools;

import com.fasterxml.jackson.databind.JsonNode;
import media.drm.DemoData;
import media.drm.Platform;
import media.drm.client.DeviceClient;
import media.drm.client.DeviceClient.Resp;
import media.drm.crypto.Crypto;
import media.drm.device.DeviceCa;
import media.drm.license.AuditLog;

import java.net.http.HttpClient;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;

/** Walks through the whole system end to end against the real HTTP API, printing each step. */
public final class Demo {
    private static int step = 0;

    public static void main(String[] args) {
        Clock clock = Clock.systemUTC();
        DeviceCa factory = DeviceCa.create();
        HttpClient http = HttpClient.newHttpClient();
        try (Platform p = Platform.start(0, factory.publicKey(), clock)) {
            DemoData.seed(p);
            var base = p.baseUri();
            say("Service up at " + base + "; catalog and accounts seeded");

            DeviceClient tv = DeviceClient.manufacture(factory, "tv-livingroom-01", "tv-box", 1, base, http, clock);
            DeviceClient laptop = DeviceClient.manufacture(factory, "laptop-browser-07", "web-browser", 3, base, http, clock);
            DeviceClient tablet = DeviceClient.manufacture(factory, "tablet-kitchen-02", "tablet", 2, base, http, clock);
            for (DeviceClient d : List.of(tv, laptop, tablet)) {
                Resp r = d.register();
                say("Register " + d.deviceId + " (security level " + d.securityLevel + "): HTTP " + r.status());
            }
            DeviceCa forger = DeviceCa.create();
            Resp forged = DeviceClient.manufacture(forger, "fake-tv-99", "tv-box", 1, base, http, clock).register();
            say("Register a device whose certificate is signed by an unknown CA: HTTP " + forged.status() + " " + forged.error());

            String aliceAccount = p.tokens.issue("alice", null, null, "account", 600); // stands in for account sign-in
            Resp start = tv.startPairing();
            String pairingId = start.body().get("pairingId").asText();
            String code = tv.currentCode(start.body());
            say("TV starts pairing and shows code " + code + " (rotates every 30 s)");
            Resp wrong = DeviceClient.confirmPairing(base, http, aliceAccount, pairingId, "000000".equals(code) ? "111111" : "000000");
            say("Alice's phone submits a wrong code: HTTP " + wrong.status() + " " + wrong.error());
            Resp ok = DeviceClient.confirmPairing(base, http, aliceAccount, pairingId, code);
            say("Alice's phone submits the right code: HTTP " + ok.status());
            Resp done = tv.completePairing(pairingId);
            say("TV completes pairing and gets a device-bound token: HTTP " + done.status());
            laptop.pairWith(aliceAccount);
            tablet.pairWith(aliceAccount);
            say("Laptop and tablet paired to alice the same way");

            Resp tvLicense = tv.requestLicense("sealed", DemoData.SHOW);
            say("TV (L1) asks for a sealed license for " + DemoData.SHOW + ": HTTP " + tvLicense.status()
                    + ", tracks " + tvLicense.body().at("/policy/tracks"));
            JsonNode first = tvLicense.body().get("keys").get(0); // keys[i] carries policy.tracks[i]
            byte[] key = tv.contentKey(tvLicense.body(), 0);
            byte[] sample = Crypto.utf8("one encrypted media sample");
            byte[] iv = Crypto.random(16);
            byte[] encrypted = Crypto.aesCtr(DemoData.packagerKey(p, first.get("kid").asText()), iv, sample);
            say("TV opens the sealed " + tvLicense.body().at("/policy/tracks/0").asText()
                    + " key with its private key and decrypts a CENC (AES-CTR) sample: "
                    + (Arrays.equals(Crypto.aesCtr(key, iv, encrypted), sample) ? "matches the original" : "MISMATCH"));

            Resp laptopLicense = laptop.requestLicense("clearkey", DemoData.SHOW);
            say("Laptop (L3) asks for a Clear Key license: HTTP " + laptopLicense.status()
                    + ", tracks " + laptopLicense.body().at("/policy/tracks") + " (no HD/UHD keys for software DRM)");

            var signed = tv.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken);
            tv.send(signed);
            Resp replay = tv.send(signed);
            say("An attacker replays a captured TV request byte for byte: HTTP " + replay.status() + " " + replay.error());

            Resp stolen = laptop.send(laptop.licenseRequest("sealed", DemoData.SHOW, List.of(), tv.accessToken));
            say("Laptop presents the TV's stolen token: HTTP " + stolen.status() + " " + stolen.error());

            Resp third = tablet.requestLicense("sealed", DemoData.SHOW);
            say("Tablet starts a third stream (alice's limit is 2): HTTP " + third.status() + " " + third.error());

            DeviceClient bobTv = DeviceClient.manufacture(factory, "tv-bob-01", "tv-box", 2, base, http, clock);
            bobTv.register();
            bobTv.pairWith(p.tokens.issue("bob", null, null, "account", 600));
            Resp bobFilm = bobTv.requestLicense("sealed", DemoData.FILM);
            say("Bob (Canada) plays his rental: HTTP " + bobFilm.status() + ", tracks " + bobFilm.body().at("/policy/tracks")
                    + ", expires at " + bobFilm.body().at("/policy/expiresAt"));
            Resp bobShow = bobTv.requestLicense("sealed", DemoData.SHOW);
            say("Bob plays a subscription show without a subscription: HTTP " + bobShow.status() + " " + bobShow.error());
            Resp bobSong = bobTv.requestLicense("sealed", DemoData.SONG);
            say("Bob plays a US-only song from Canada: HTTP " + bobSong.status() + " " + bobSong.error());

            Resp revoke = tv.send(java.net.http.HttpRequest.newBuilder(base.resolve("/v1/devices/" + tv.deviceId + "/revoke"))
                    .header("Authorization", "Bearer " + aliceAccount)
                    .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build());
            say("Alice revokes the TV from her account: HTTP " + revoke.status());
            Resp afterRevoke = tv.requestLicense("sealed", DemoData.SHOW);
            say("The revoked TV asks again: HTTP " + afterRevoke.status() + " " + afterRevoke.error());
            Resp tabletNow = tablet.requestLicense("sealed", DemoData.SHOW);
            say("Revoking freed a stream slot, so the tablet can play: HTTP " + tabletNow.status());

            say("Alice's audit log for today (Cassandra partition alice|" + AuditLog.day(p.now()) + "), newest first:");
            for (AuditLog.Event e : p.audit.byUserDay("alice", AuditLog.day(p.now()))) {
                System.out.printf("      %-18s %-8s %-8s %s%n", e.deviceId(), e.drm(), e.outcome(), e.detail());
            }
        }
    }

    private static void say(String line) {
        System.out.printf("%2d. %s%n", ++step, line);
    }
}
