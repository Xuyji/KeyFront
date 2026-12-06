package media.drm.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.MissingNode;
import media.drm.auth.ProofVerifier;
import media.drm.crypto.Crypto;
import media.drm.crypto.SealedBox;
import media.drm.device.DeviceCa;
import media.drm.device.DeviceCert;
import media.drm.device.Otp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.util.List;
import java.util.Map;

/**
 * A simulated playback device: it holds its private keys (a real device keeps them in its TEE),
 * signs every request, and opens sealed licenses. Used by the demo, the load test and the tests.
 */
public final class DeviceClient {
    private static final ObjectMapper JSON = new ObjectMapper();

    public record Resp(int status, JsonNode body) {
        public boolean ok() {
            return status / 100 == 2;
        }

        public String error() {
            return body.path("title").asText("");
        }
    }

    public final String deviceId;
    public final int securityLevel;
    private final KeyPair signKeys;
    private final KeyPair encKeys;
    private final DeviceCert cert;
    private final URI base;
    private final HttpClient http;
    private final Clock clock;
    public volatile String accessToken;

    private DeviceClient(String deviceId, int level, KeyPair sign, KeyPair enc, DeviceCert cert, URI base, HttpClient http, Clock clock) {
        this.deviceId = deviceId;
        this.securityLevel = level;
        this.signKeys = sign;
        this.encKeys = enc;
        this.cert = cert;
        this.base = base;
        this.http = http;
        this.clock = clock;
    }

    /** The factory: generates the device's key pairs and has the CA certify them. */
    public static DeviceClient manufacture(DeviceCa ca, String deviceId, String model, int level, URI base, HttpClient http, Clock clock) {
        return manufacture(ca, deviceId, model, level, base, http, clock, clock.instant().getEpochSecond() + 5L * 365 * 86400);
    }

    /** @param notAfter certificate expiry, epoch seconds */
    public static DeviceClient manufacture(DeviceCa ca, String deviceId, String model, int level, URI base, HttpClient http,
                                           Clock clock, long notAfter) {
        KeyPair sign = Crypto.generate("EC");
        KeyPair enc = Crypto.generate("EC");
        DeviceCert cert = ca.issue(deviceId, model, level, sign.getPublic(), enc.getPublic(), notAfter);
        return new DeviceClient(deviceId, level, sign, enc, cert, base, http, clock);
    }

    public Resp register() {
        return send(HttpRequest.newBuilder(base.resolve("/v1/devices"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json(cert))).build());
    }

    public Resp startPairing() {
        return send(signed("POST", "/v1/pair/start", json(Map.of()), null));
    }

    /** The code the device's screen shows right now for a started pairing. */
    public String currentCode(JsonNode started) {
        int digits = started.get("digits").asInt();
        return Otp.format(Otp.totp(started.get("alg").asText(), Crypto.unb64(started.get("secret").asText()),
                clock.instant().getEpochSecond(), started.get("period").asInt(), digits), digits);
    }

    public Resp completePairing(String pairingId) {
        Resp r = send(signed("POST", "/v1/pair/complete", json(Map.of("pairingId", pairingId)), null));
        if (r.ok()) accessToken = r.body().get("accessToken").asText();
        return r;
    }

    /** The whole pairing, with the user's phone (holding an account token) typing the code. */
    public void pairWith(String accountToken) {
        Resp start = startPairing();
        if (!start.ok()) throw new IllegalStateException("pair/start: " + start);
        String pairingId = start.body().get("pairingId").asText();
        Resp confirm = confirmPairing(base, http, accountToken, pairingId, currentCode(start.body()));
        if (!confirm.ok()) throw new IllegalStateException("pair/confirm: " + confirm);
        Resp done = completePairing(pairingId);
        if (!done.ok()) throw new IllegalStateException("pair/complete: " + done);
    }

    /** What the user's phone sends. */
    public static Resp confirmPairing(URI base, HttpClient http, String accountToken, String pairingId, String code) {
        return send(http, HttpRequest.newBuilder(base.resolve("/v1/pair/confirm"))
                .header("Authorization", "Bearer " + accountToken)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json(Map.of("pairingId", pairingId, "code", code)))).build());
    }

    public HttpRequest licenseRequest(String drm, String titleId, List<String> kids, String token) {
        String path = "/v1/license/" + drm + "?title=" + URLEncoder.encode(titleId, StandardCharsets.UTF_8);
        return signed("POST", path, json(Map.of("kids", kids, "type", "temporary")), token);
    }

    public Resp requestLicense(String drm, String titleId) {
        return send(licenseRequest(drm, titleId, List.of(), accessToken));
    }

    /** Recovers the content key of license.keys[i], opening it with the device key if sealed. */
    public byte[] contentKey(JsonNode license, int i) {
        JsonNode entry = license.get("keys").get(i);
        if (entry.has("k")) return Crypto.unb64(entry.get("k").asText());
        return SealedBox.open(encKeys.getPrivate(), license.get("epk").asText(), entry.get("kid").asText(), entry.get("ct").asText());
    }

    /** Builds a request carrying a fresh device proof (and the token, if given). */
    public HttpRequest signed(String method, String pathAndQuery, byte[] body, String token) {
        String ts = Long.toString(clock.instant().getEpochSecond());
        String nonce = Crypto.b64(Crypto.random(16));
        byte[] sig = Crypto.sign(Crypto.EC_SIG, signKeys.getPrivate(),
                Crypto.utf8(ProofVerifier.canonical(method, pathAndQuery, ts, nonce, body)));
        HttpRequest.Builder b = HttpRequest.newBuilder(base.resolve(pathAndQuery))
                .header("Content-Type", "application/json")
                .header("X-Device-Id", deviceId)
                .header("X-Device-Ts", ts)
                .header("X-Device-Nonce", nonce)
                .header("X-Device-Proof", Crypto.b64(sig))
                .method(method, HttpRequest.BodyPublishers.ofByteArray(body));
        if (token != null) b.header("Authorization", "Bearer " + token);
        return b.build();
    }

    public Resp send(HttpRequest r) {
        return send(http, r);
    }

    private static Resp send(HttpClient http, HttpRequest r) {
        try {
            HttpResponse<byte[]> resp = http.send(r, HttpResponse.BodyHandlers.ofByteArray());
            JsonNode body = resp.body().length == 0 ? MissingNode.getInstance() : JSON.readTree(resp.body());
            return new Resp(resp.statusCode(), body);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static byte[] json(Object o) {
        try {
            return JSON.writeValueAsBytes(o);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
