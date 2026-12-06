package media.drm.tools;

import media.drm.DemoData;
import media.drm.Platform;
import media.drm.client.DeviceClient;
import media.drm.device.DeviceCa;
import media.drm.http.LatencyHistogram;

import java.net.http.HttpClient;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.LongAdder;

/**
 * Closed-loop load test of the license endpoint: N paired devices, C concurrent clients, each
 * sending signed license requests back to back for a fixed time. Client and server share the
 * machine, so client-side signing competes with the server for CPU.
 *
 * Usage: loadtest [devices=500] [concurrency=64] [seconds=20] [drm=sealed]
 */
public final class LoadTest {
    public static void main(String[] args) throws Exception {
        int devices = args.length > 0 ? Integer.parseInt(args[0]) : 500;
        int concurrency = args.length > 1 ? Integer.parseInt(args[1]) : 64;
        int seconds = args.length > 2 ? Integer.parseInt(args[2]) : 20;
        String drm = args.length > 3 ? args[3] : "sealed";

        Clock clock = Clock.systemUTC();
        DeviceCa factory = DeviceCa.create();
        try (Platform p = Platform.start(0, factory.publicKey(), clock);
             ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            DemoData.seed(p);
            HttpClient http = HttpClient.newBuilder().executor(pool).build();
            System.out.printf("setup: %d users and devices (register + OTP pairing over HTTP)...%n", devices);
            List<DeviceClient> clients = new ArrayList<>();
            for (int i = 0; i < devices; i++) {
                String user = "load-user-" + i;
                DemoData.user(p, user, "US", 2);
                DemoData.subscribe(p, user, "video_plus", p.now() + 86400);
                DeviceClient d = DeviceClient.manufacture(factory, "load-dev-" + i, "tv-box", 1 + i % 3, p.baseUri(), http, clock);
                if (!d.register().ok()) throw new IllegalStateException("register failed");
                d.pairWith(p.tokens.issue(user, null, null, "account", 600));
                clients.add(d);
            }

            run(clients, concurrency, 5, drm, pool, null); // warm-up: JIT, pools, caches
            LatencyHistogram client = new LatencyHistogram();
            Map<Integer, LongAdder> statuses = new ConcurrentHashMap<>();
            long t0 = System.nanoTime();
            long done = run(clients, concurrency, seconds, drm, pool, (status, nanos) -> {
                client.record(nanos);
                statuses.computeIfAbsent(status, s -> new LongAdder()).increment();
            });
            double secs = (System.nanoTime() - t0) / 1e9;

            LatencyHistogram server = p.metrics.histogram("license");
            System.out.printf("%nlicense requests (%s): %d in %.1f s = %.0f req/s, %d clients, %d devices, %d cores%n",
                    drm, done, secs, done / secs, concurrency, devices, Runtime.getRuntime().availableProcessors());
            System.out.printf("status codes: %s%n", new TreeMap<>(statuses));
            System.out.printf("client-observed latency ms: p50 %.2f  p90 %.2f  p99 %.2f  p99.9 %.2f%n",
                    client.quantileMicros(.5) / 1e3, client.quantileMicros(.9) / 1e3, client.quantileMicros(.99) / 1e3, client.quantileMicros(.999) / 1e3);
            System.out.printf("server handler latency ms (incl. warm-up): p50 %.2f  p99 %.2f%n",
                    server.quantileMicros(.5) / 1e3, server.quantileMicros(.99) / 1e3);
        }
    }

    interface Sink {
        void accept(int status, long nanos);
    }

    private static long run(List<DeviceClient> clients, int concurrency, int seconds, String drm, ExecutorService pool, Sink sink) throws Exception {
        long deadline = System.nanoTime() + seconds * 1_000_000_000L;
        LongAdder count = new LongAdder();
        List<java.util.concurrent.Future<?>> workers = new ArrayList<>();
        for (int w = 0; w < concurrency; w++) {
            int start = w;
            workers.add(pool.submit(() -> {
                for (int i = start; System.nanoTime() < deadline; i += concurrency) {
                    DeviceClient d = clients.get(i % clients.size());
                    long t = System.nanoTime();
                    int status = d.requestLicense(drm, DemoData.SHOW).status();
                    if (sink != null) sink.accept(status, System.nanoTime() - t);
                    count.increment();
                }
            }));
        }
        for (var f : workers) f.get();
        return count.sum();
    }
}
