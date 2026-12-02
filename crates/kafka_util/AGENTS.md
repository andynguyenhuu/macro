# kafka_util

## What it is

Shared environment-aware Kafka transports: plaintext locally, MSK IAM in hosted
environments, with trace propagation and typed grouped/ungrouped consumers.

## Start here

- `src/lib.rs`: group markers, assignment, publish/receive and configuration.
- `src/msk_iam.rs`: OAuth token refresh; statistics observers must preserve it.
- `src/statistics.rs`: opt-in callbacks for ungrouped consumers, without changing
  assignment or commit behavior, the warning for refused commits, the
  partitions a member lost (`take_revoked`), and those not marked since they
  were assigned (`Unmarked`).
  Observers must not block or log raw statistics.
- `src/progress.rs`: per-partition position and backlog from a sample, and
  `assess`, whether a consumer is progressing (fresh sample, brokers up,
  partitions caught up or advancing). The webhook stream's heartbeat and the
  notification consumer's health read it.

## Scope

- Owns transport mechanics, not domain event decoding or retry policy.
- Grouped consumers mark records handled (`mark_handled`, an in-memory stored
  offset); the client commits the marks every second, on revocation and when
  the consumer is dropped, and at once, asynchronously, at a partition's
  first mark since it was assigned (`commit_first_mark`, which commits the
  client's marks, never a given offset). Never commit per record: an
  async commit per record queued one request each behind a backlog until the
  email focus worker ran out of memory (1.27 GiB draining 1M records in a local test, 15 MiB marking).
  The one exception is a consumer whose replay starts work it can't
  deduplicate, such as the agent harness's commands and the agent trigger
  consumers: it commits each record synchronously (`commit_handled`).
  A consumer that finishes records out of order tracks them itself and
  marks a partition's next offset (`mark_position`), as the search
  processing service's offset ledger does.
- Read-ahead is bounded by default (`Prefetch::DEFAULT`); a group opts out with
  `Prefetch::Unbounded` only after measuring it needs the throughput.
- `Ungrouped` always uses manual assignment with automatic commits/stores off.
- Used by `macro_event_broker` and other domain Kafka adapters.

## Checks

- `cargo test -p kafka_util` (`SQLX_OFFLINE` unset).
- The in-process librdkafka mock broker tests verify statistics, uncommitted
  application offsets, marks committed on the timer, at a partition's first
  mark and on close, and the bounded prefetch; no external Kafka/Docker setup is needed. The mock broker
  refuses commits while a group rebalances (real Kafka accepts them), so prove
  commits on revocation against a real broker.

## Gotchas

- A dropped grouped consumer closes: it commits its marks and leaves the
  group, blocking the thread until done. Drop it before the process exits; a
  member killed without closing replays about a second of handled records, more
  while the group rebalances or its coordinator isn't answering commits. On a
  partition with no committed offset yet, a `Latest` group's member killed
  before its first mark's commit lands resumes at the newest record instead,
  skipping what it received; committing that mark at once keeps the window
  as short as committing each record did.
- No caller sees a timer, first-mark, revocation or close commit: `StatisticsContext`
  logs one the broker refuses ("Kafka refused a commit of marked records"),
  naming up to ten refused partitions. A close commit's result can go
  unlogged: rust-rdkafka stops serving callbacks once the client says it
  closed.
- A consumer that keeps its own record of what it marked, or of records still
  in flight, forgets a partition's once `take_revoked` names it (call it after
  each receive): the client forgets its marks for a lost partition, and the
  partition comes back at the group's committed offset, which another member
  may have moved. A refused mark (`mark_handled` or `mark_position` returns
  false) is not enough: a partition can be lost and come back with no mark
  attempted in between.
- Mark each partition's records in received order. A mark below the group's
  committed offset can be committed, moving the group back, and closing hung
  in tests after a mark moved back below an earlier one.
- Statistics callbacks run while polling, not independently of consumption.
  Health reporters must detect stale samples rather than repeating old zero lag.
- A grouped consumer reads all its partitions from one local queue, and
  librdkafka's queue limits apply to that queue as a whole. With the defaults a
  backlogged partition puts up to 100,000 records ahead of every other
  partition's; `GroupName::PREFETCH` bounds it per group, to 500 by default. A bounded queue also
  caps how fast quick records drain, about one fetch per partition per
  `BOUNDED_FETCH_QUEUE_BACKOFF_MS`, and a record batch larger than the fetch
  size is still fetched whole.
- Consumer-group lag cannot describe an ungrouped consumer; use application
  positions and explicitly handle unknown offsets and prefetched records.
- `position` and `cached_watermarks` read the client's own state without a
  broker request, and the fetcher keeps the watermarks current while the
  application is not receiving, so they work where statistics go stale. A
  partition's high watermark stops moving once its prefetch queue is full.
- `KafkaEventProducer::send` records the payload's event type on the
  `kafka.publish` span as `macro.event.type`.
- With `auto.offset.reset` set, librdkafka resets a partition's position after
  an error (out of range, a truncated log, a failing offset query) without
  telling the application; it only logs an `OFFSET` warning. Every consumer counts those in `kafka.consumer.offset_resets`
  (`topic`), which the search freshness monitors read. rust-rdkafka sets
  librdkafka's log level from the `log` crate's (off in tests), so consumer
  configs keep it at warning or above; a lower level hides the reset.
