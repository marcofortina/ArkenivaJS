# Changelog

## 0.1.0

- Validate bounded retention metadata concurrently and recheck moved paths so absent JSONL slots do not serialize rotation latency; preserve ownership refusal and export deadlines.
- Append complete JSONL records together up to each rotation boundary to avoid per-record filesystem round trips under continuous traffic; retain synchronization, ownership, deadlines and uncertain-write refusal.
- Compare exact native lock identities during JSONL shutdown so adjacent 64-bit inode or device values cannot authorize removal of a replacement lock.
- Establish explicit unsafe permissions in the JSONL rejection fixture independently of the process umask; preserve collector policy and production behavior.
- Capture tenant verification with its original receiver without executable metadata, and observe invalid asynchronous failures without trusting promise method overrides.

- Register the tenant routing operation count as a standard technical quantity without changing the event envelope.
- Register HTTP request bytes and GraphQL operation, field, loader and subscription technical usage dimensions with fixed units.

- Isolate background consumers from publisher request scopes with `withoutScope`.
- Register messaging publication, elapsed time and application payload dimensions.
- Preserve verified tenant provenance, independent event export and bounded accounting.
