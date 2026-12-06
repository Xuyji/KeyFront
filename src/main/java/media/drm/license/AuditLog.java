package media.drm.license;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * Append-only log of license decisions, modeled for Cassandra: partition (user_id, day), newest
 * first, so "what did this account do today" is a single-partition read and partitions stay
 * bounded. See cassandra/schema.cql for the table and the other access pattern.
 */
public interface AuditLog {
    record Event(String userId, long at, String deviceId, String titleId, String drm, String outcome, String detail) {}

    void record(Event e);

    List<Event> byUserDay(String userId, LocalDate day);

    static LocalDate day(long epochSec) {
        return LocalDate.ofInstant(Instant.ofEpochSecond(epochSec), ZoneOffset.UTC);
    }

    /** In-process implementation with the same partitioning as the Cassandra table. */
    final class InMemory implements AuditLog {
        private final Map<String, ConcurrentLinkedDeque<Event>> partitions = new ConcurrentHashMap<>();

        public void record(Event e) {
            partitions.computeIfAbsent(e.userId() + "|" + day(e.at()), k -> new ConcurrentLinkedDeque<>()).addFirst(e);
        }

        public List<Event> byUserDay(String userId, LocalDate day) {
            var p = partitions.get(userId + "|" + day);
            return p == null ? List.of() : List.copyOf(p);
        }
    }
}
