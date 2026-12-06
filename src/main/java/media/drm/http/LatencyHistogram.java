package media.drm.http;

import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.atomic.LongAdder;

/**
 * Lock-free latency histogram with log-spaced buckets (each 5% wider than the last), so any
 * reported percentile is within 5% of the true value from 1 us to about 5 minutes.
 */
public final class LatencyHistogram {
    private static final double GROWTH = 1.05;
    private static final double LOG_GROWTH = Math.log(GROWTH);
    private static final int BUCKETS = 400;

    private final AtomicLongArray counts = new AtomicLongArray(BUCKETS);
    private final LongAdder total = new LongAdder();
    private final LongAdder sumNanos = new LongAdder();

    public void record(long nanos) {
        double micros = Math.max(1.0, nanos / 1_000.0);
        int i = (int) Math.min(BUCKETS - 1, Math.ceil(Math.log(micros) / LOG_GROWTH));
        counts.incrementAndGet(i);
        total.increment();
        sumNanos.add(nanos);
    }

    public long count() {
        return total.sum();
    }

    public double sumSeconds() {
        return sumNanos.sum() / 1e9;
    }

    /** Upper bound of the bucket holding the q-quantile, in microseconds (0 when empty). */
    public double quantileMicros(double q) {
        long n = 0;
        for (int i = 0; i < BUCKETS; i++) n += counts.get(i);
        if (n == 0) return 0;
        long rank = Math.max(1, (long) Math.ceil(q * n));
        long seen = 0;
        for (int i = 0; i < BUCKETS; i++) {
            seen += counts.get(i);
            if (seen >= rank) return Math.pow(GROWTH, i);
        }
        return Math.pow(GROWTH, BUCKETS - 1);
    }
}
