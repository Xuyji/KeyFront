-- Cassandra side of Keyfront: high-volume, append-heavy data that is read by known keys.
-- (Accounts, rights and keys stay relational: they need transactions and strong consistency.)
-- The in-process AuditLog.InMemory uses the same partitioning as license_events_by_user_day.

CREATE KEYSPACE IF NOT EXISTS keyfront
  WITH replication = {'class': 'NetworkTopologyStrategy', 'us-west': 3, 'us-east': 3};

-- Q1 (support, account security): "license events for user U on day D, newest first".
-- (user_id, day) keeps partitions bounded and makes the read a single-partition slice.
-- Written at LOCAL_QUORUM; 90-day TTL with time-window compaction so expired data drops by whole SSTables.
CREATE TABLE IF NOT EXISTS keyfront.license_events_by_user_day (
  user_id    text,
  day        date,
  event_time timeuuid,
  device_id  text,
  title_id   text,
  drm        text,
  outcome    text,     -- issued | denied
  detail     text,     -- tracks issued, or the denial code
  PRIMARY KEY ((user_id, day), event_time)
) WITH CLUSTERING ORDER BY (event_time DESC)
  AND default_time_to_live = 7776000
  AND compaction = {'class': 'TimeWindowCompactionStrategy', 'compaction_window_unit': 'DAYS', 'compaction_window_size': 1};

-- Q2 (anti-piracy): "which devices pulled keys for title T in hour H".
-- A new release can draw millions of licenses an hour, so each hour is split into 16 buckets
-- (bucket = hash(device_id) % 16) to keep partitions small; readers fan out over the 16.
CREATE TABLE IF NOT EXISTS keyfront.license_events_by_title_hour (
  title_id   text,
  hour       timestamp,
  bucket     tinyint,
  event_time timeuuid,
  user_id    text,
  device_id  text,
  outcome    text,
  PRIMARY KEY ((title_id, hour, bucket), event_time)
) WITH CLUSTERING ORDER BY (event_time DESC)
  AND default_time_to_live = 2592000
  AND compaction = {'class': 'TimeWindowCompactionStrategy', 'compaction_window_unit': 'HOURS', 'compaction_window_size': 6};

-- Fleet-wide stream limit (replaces the in-memory StreamLeases when running several instances).
-- One row per user, so a lightweight transaction (Paxos, LOCAL_SERIAL) can compare-and-set the
-- whole lease map:  UPDATE stream_leases SET leases = ?, version = ? WHERE user_id = ? IF version = ?
CREATE TABLE IF NOT EXISTS keyfront.stream_leases (
  user_id text PRIMARY KEY,
  leases  map<text, timestamp>,   -- device_id -> lease expiry
  version bigint
);
