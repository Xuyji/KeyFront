package media.drm;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Lets a periodic cleanup run at most once per interval, from whichever caller gets there first.
 * Sweeping on a size threshold instead made every request scan the whole map once the map held
 * that many live entries (PERFORMANCE.md, "Found in review").
 */
public final class Throttle {
    private final long intervalSec;
    private final AtomicLong last = new AtomicLong();

    public Throttle(long intervalSec) {
        this.intervalSec = intervalSec;
    }

    public boolean tryAcquire(long nowSec) {
        long prev = last.get();
        return nowSec - prev >= intervalSec && last.compareAndSet(prev, nowSec);
    }
}
