package media.drm;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ThrottleTest {
    @Test
    void allowsOneRunPerInterval() {
        Throttle t = new Throttle(1);
        assertTrue(t.tryAcquire(1_000));
        assertFalse(t.tryAcquire(1_000));
        assertTrue(t.tryAcquire(1_001));
        assertFalse(t.tryAcquire(1_001));
    }
}
