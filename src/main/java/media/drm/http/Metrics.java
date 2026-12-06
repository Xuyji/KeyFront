package media.drm.http;

import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/** Per-route latency and status counts, rendered in the Prometheus text format. */
public final class Metrics {
    private static final double[] QUANTILES = {0.5, 0.9, 0.99, 0.999};

    private final Map<String, LatencyHistogram> latency = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> statuses = new ConcurrentHashMap<>();

    public void record(String route, int status, long nanos) {
        latency.computeIfAbsent(route, r -> new LatencyHistogram()).record(nanos);
        statuses.computeIfAbsent(route + "\u0000" + status, k -> new LongAdder()).increment();
    }

    public LatencyHistogram histogram(String route) {
        return latency.get(route);
    }

    public String render() {
        StringBuilder sb = new StringBuilder();
        sb.append("# TYPE keyfront_request_seconds summary\n");
        new TreeMap<>(latency).forEach((route, h) -> {
            for (double q : QUANTILES) {
                sb.append("keyfront_request_seconds{route=\"").append(route).append("\",quantile=\"").append(q).append("\"} ")
                        .append(h.quantileMicros(q) / 1e6).append('\n');
            }
            sb.append("keyfront_request_seconds_sum{route=\"").append(route).append("\"} ").append(h.sumSeconds()).append('\n');
            sb.append("keyfront_request_seconds_count{route=\"").append(route).append("\"} ").append(h.count()).append('\n');
        });
        sb.append("# TYPE keyfront_requests_total counter\n");
        new TreeMap<>(statuses).forEach((key, n) -> {
            String[] k = key.split("\u0000");
            sb.append("keyfront_requests_total{route=\"").append(k[0]).append("\",status=\"").append(k[1]).append("\"} ")
                    .append(n.sum()).append('\n');
        });
        return sb.toString();
    }
}
