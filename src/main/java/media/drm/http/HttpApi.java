package media.drm.http;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import media.drm.ApiException;
import media.drm.Platform;
import media.drm.auth.TokenService.Claims;
import media.drm.device.DeviceCert;
import media.drm.device.DeviceRegistry.Device;
import media.drm.license.AuditLog;
import media.drm.license.DrmSystem;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HTTP API on the JDK's built-in server with one virtual thread per request.
 * TLS is expected to terminate at the edge (load balancer / service mesh) in front of this.
 */
public final class HttpApi implements AutoCloseable {
    public static final long TOKEN_TTL_SEC = 3600;
    private static final int MAX_BODY = 64 * 1024;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern REVOKE = Pattern.compile("^/v1/devices/([^/]+)/revoke$");

    private record Text(String body) {}

    private final Platform p;
    private final HttpServer server;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public HttpApi(Platform platform, int port) throws IOException {
        this.p = platform;
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 4096);
        server.setExecutor(executor);
        server.createContext("/", this::handle);
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    private void handle(HttpExchange ex) {
        long t0 = System.nanoTime();
        String[] route = {"unmatched"};
        int status;
        byte[] out;
        String type = "application/json";
        try {
            Object result = dispatch(ex, route);
            status = 200;
            if (result instanceof Text t) {
                out = t.body().getBytes(StandardCharsets.UTF_8);
                type = "text/plain; version=0.0.4";
            } else {
                out = JSON.writeValueAsBytes(result);
            }
        } catch (ApiException e) {
            status = e.status;
            out = problem(e.status, e.code, e.getMessage());
            type = "application/problem+json";
        } catch (Exception e) {
            System.err.println("unhandled error on " + ex.getRequestURI().getRawPath() + ": " + e);
            status = 500;
            out = problem(500, "internal", "internal error");
            type = "application/problem+json";
        }
        try (ex) {
            ex.getResponseHeaders().set("Content-Type", type);
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            ex.sendResponseHeaders(status, out.length);
            ex.getResponseBody().write(out);
        } catch (IOException ignored) {
            // client went away
        } finally {
            p.metrics.record(route[0], status, System.nanoTime() - t0);
        }
    }

    private Object dispatch(HttpExchange ex, String[] route) throws IOException {
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getRawPath();
        byte[] body = readBody(ex);

        if (method.equals("GET") && path.equals("/healthz")) {
            route[0] = "healthz";
            return Map.of("status", "ok");
        }
        if (method.equals("GET") && path.equals("/metrics")) {
            route[0] = "metrics";
            return new Text(p.metrics.render());
        }
        if (!method.equals("POST")) throw new ApiException(405, "method_not_allowed", method + " not supported");

        if (path.equals("/v1/devices")) {
            route[0] = "register";
            Device d = p.devices.register(parse(body, DeviceCert.class));
            return Map.of("deviceId", d.deviceId(), "securityLevel", d.securityLevel());
        }
        if (path.equals("/v1/pair/start")) {
            route[0] = "pair_start";
            return p.pairing.start(device(ex, body).deviceId());
        }
        if (path.equals("/v1/pair/confirm")) {
            route[0] = "pair_confirm";
            Claims account = bearer(ex, "account");
            JsonNode j = tree(body);
            p.pairing.confirm(account.sub(), j.path("pairingId").asText(null), j.path("code").asText(null));
            return Map.of("status", "confirmed");
        }
        if (path.equals("/v1/pair/complete")) {
            route[0] = "pair_complete";
            Device d = device(ex, body);
            String userId = p.pairing.complete(d.deviceId(), tree(body).path("pairingId").asText(null));
            p.devices.bindUser(d.deviceId(), userId);
            String token = p.tokens.issue(userId, d.deviceId(), d.thumbprint(), "license", TOKEN_TTL_SEC);
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("accessToken", token);
            r.put("tokenType", "Bearer");
            r.put("expiresIn", TOKEN_TTL_SEC);
            return r;
        }
        if (path.startsWith("/v1/license/")) {
            route[0] = "license";
            DrmSystem drm = p.drms.get(path.substring("/v1/license/".length()));
            if (drm == null) throw new ApiException(404, "unknown_drm", "supported: " + p.drms.keySet());
            String title = queryParam(ex, "title");
            if (title == null) throw new ApiException(400, "missing_title", "title query parameter is required");
            Claims c = bearer(ex, "license");
            Device d;
            Set<String> kids;
            try {
                d = device(ex, body);
                if (!d.deviceId().equals(c.did()) || !d.thumbprint().equals(c.jkt()) || !c.sub().equals(d.userId())) {
                    throw new ApiException(401, "token_not_bound", "token was not issued to this device");
                }
                kids = kids(body);
            } catch (ApiException e) {
                // A valid token names the account, so a revoked device, replay or stolen token shows up in
                // the victim's log. Requests without a valid token can't be attributed to an account.
                String deviceId = Objects.toString(header(ex, "X-Device-Id"), "");
                p.audit.record(new AuditLog.Event(c.sub(), p.now(), deviceId.substring(0, Math.min(64, deviceId.length())),
                        title, drm.id(), "denied", e.code));
                throw e;
            }
            return p.licenses.issue(drm, title, kids, c, d); // audits its own decisions
        }
        Matcher m = REVOKE.matcher(path);
        if (m.matches()) {
            route[0] = "revoke";
            Claims account = bearer(ex, "account");
            Device d = p.devices.get(m.group(1));
            if (d == null || !account.sub().equals(d.userId())) throw new ApiException(404, "unknown_device", "no such device on this account");
            p.devices.revoke(d.deviceId());
            p.leases.release(account.sub(), d.deviceId());
            return Map.of("status", "revoked");
        }
        throw new ApiException(404, "not_found", "no route for " + path);
    }

    /** Authenticates the calling device by its signed request. */
    private Device device(HttpExchange ex, byte[] body) {
        Device d = p.devices.get(header(ex, "X-Device-Id"));
        if (d == null) throw new ApiException(401, "unknown_device", "device is not registered");
        if (d.revoked()) throw new ApiException(401, "device_revoked", "device has been revoked");
        if (d.notAfter() <= p.now()) throw new ApiException(401, "device_cert_expired", "device certificate expired");
        String raw = ex.getRequestURI().getRawQuery();
        String pathAndQuery = ex.getRequestURI().getRawPath() + (raw == null ? "" : "?" + raw);
        p.proofs.verify(d, ex.getRequestMethod(), pathAndQuery,
                header(ex, "X-Device-Ts"), header(ex, "X-Device-Nonce"), header(ex, "X-Device-Proof"), body);
        return d;
    }

    private Claims bearer(HttpExchange ex, String scope) {
        String auth = header(ex, "Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) throw new ApiException(401, "invalid_token", "missing bearer token");
        return p.tokens.verify(auth.substring("Bearer ".length()), scope);
    }

    /** Accepts the W3C Clear Key license request body: {"kids":[...],"type":"temporary"}. Empty body = all keys. */
    private static Set<String> kids(byte[] body) {
        Set<String> kids = new LinkedHashSet<>();
        if (body.length == 0) return kids;
        JsonNode arr = tree(body).path("kids");
        if (!arr.isMissingNode() && !arr.isArray()) throw new ApiException(400, "bad_request", "kids must be an array");
        if (arr.size() > 32) throw new ApiException(400, "bad_request", "too many kids");
        arr.forEach(k -> kids.add(k.asText()));
        return kids;
    }

    private static byte[] readBody(HttpExchange ex) throws IOException {
        try (InputStream in = ex.getRequestBody()) {
            byte[] b = in.readNBytes(MAX_BODY + 1);
            if (b.length > MAX_BODY) throw new ApiException(413, "body_too_large", "max " + MAX_BODY + " bytes");
            return b;
        }
    }

    private static String header(HttpExchange ex, String name) {
        return ex.getRequestHeaders().getFirst(name);
    }

    private static String queryParam(HttpExchange ex, String name) {
        String q = ex.getRequestURI().getRawQuery();
        if (q == null) return null;
        for (String pair : q.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8).equals(name)) {
                return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static JsonNode tree(byte[] body) {
        try {
            JsonNode n = JSON.readTree(body);
            if (n == null || !n.isObject()) throw new ApiException(400, "bad_json", "expected a JSON object");
            return n;
        } catch (IOException e) {
            throw new ApiException(400, "bad_json", "malformed JSON");
        }
    }

    private static <T> T parse(byte[] body, Class<T> type) {
        try {
            return JSON.readValue(body, type);
        } catch (IOException e) {
            throw new ApiException(400, "bad_json", "malformed " + type.getSimpleName());
        }
    }

    private static byte[] problem(int status, String code, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "urn:keyfront:error:" + code);
        m.put("title", code);
        m.put("status", status);
        m.put("detail", detail);
        try {
            return JSON.writeValueAsBytes(m);
        } catch (IOException e) {
            return new byte[0];
        }
    }

    @Override
    public void close() {
        server.stop(0);
        executor.close();
    }
}
