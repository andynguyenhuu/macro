# kafka_util

Shared environment-aware Kafka producer and consumer transports for backend adapters.

The crate centralizes plaintext-local versus MSK-IAM construction, provides a delivery-confirmed event producer, and exposes two type-safe consumption modes:

- Named consumer groups implement `GroupName` and may subscribe, pause, receive, and mark records handled (`mark_handled`, `mark_position`; the client commits the marks about once a second, on revocation and on close, and at once at a partition's first mark since it was assigned), and declare where new partitions start (`INITIAL_OFFSET`) and how far ahead of the application they fetch (`PREFETCH`).
- `Ungrouped` consumers use manual partition assignment and may pause and receive, but cannot subscribe, mark or commit.

Ungrouped consumers assign every current partition at an explicit earliest or latest offset. Application adapters remain responsible for domain mapping, decoding, retries, poison-message handling, and refreshing assignments if topic partition counts change.
