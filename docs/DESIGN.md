# TLS ALPN Backend Cutover Design

## 1. Problem model

A cutover changes four coupled namespaces at once:

1. client-facing SNI route and listener ALPN;
2. leaf certificate identity and trust generation;
3. tenant/authenticated principal;
4. backend endpoint generation and upstream HTTP protocol/ALPN.

The unsafe implementation keys its pool by `(host, port)` and lets configuration events overwrite mutable connection/protocol state. That permits old h2 connections to reach an HTTP/1.1-only backend, delayed old configuration to restore h2 on a newer connection, and A/B/C tenants to share one connection identity.

The safe validator treats every accepted negotiation as an immutable binding. Configuration can publish a newer complete snapshot, but it cannot mutate an existing connection's protocol or identity.

## 2. Snapshot and revision rules

`RouteSnapshot` is the atomic unit of configuration. It contains routes, certificates, trust generations, endpoints and a monotonic integer revision. `MonotonicConfigStore.publish` accepts only `revision > current.revision`; lower or equal revisions return `STALE_CONFIG_REVISION` and do not replace the active snapshot.

Before publication, `validate_snapshot` checks:

- every route references existing certificate, trust and endpoint;
- frontend ALPN and upstream ALPN sets are non-empty;
- `backend_protocol` is the first upstream offer;
- `http_version` matches the ALPN protocol;
- the endpoint supports the required backend protocol;
- the certificate covers the route SNI pattern;
- trust epoch keys match route references;
- exact SNI routes do not conflict.

The canonical target is coherent: A and C move from h2/G1 to HTTP/1.1/G2, B rotates certificate/trust but remains h2/G2, and Console remains h2/G1.

## 3. Connection identity

`PoolIdentity.key()` is a deterministic pipe-delimited string over all fields that can change routing, TLS identity or protocol. Two connections are reusable only when the complete key matches and the connection is `READY` with stream capacity.

The edge side stores the corresponding `EdgeConnection` binding fingerprint. A request must match its authenticated tenant, principal and SNI, and the edge fingerprint must equal the current snapshot fingerprint for its pinned route coordinates. A draining edge is rejected before pool selection.

Protocol translation is allowed across two connections:

```text
client -- h2/TLS/G2 cert/trust --> edge
edge   -- http/1.1/TLS/G2 binding --> backend generation 2
```

It is never represented as one upstream connection changing ALPN after negotiation.

## 4. TLS session handling

Session tickets are HMAC-SHA256 signed tokens containing `session_id`, tenant, principal, SNI, selected frontend ALPN, certificate ID/fingerprint, trust epoch, route/version/config revision, complete binding fingerprint and expiry.

Resume proceeds in this order:

1. verify token signature and expiry;
2. load the bounded session record;
3. reject revoked/expired/unknown sessions;
4. compare tenant and principal with the presented credential;
5. recompute the current complete binding and compare fingerprints;
6. compare negotiated ALPN with the immutable session protocol;
7. only then return `RESUMED`.

Any fence failure falls back to a full handshake using the current snapshot and current client credential. A failed resume never creates a mixed connection and never delivers a request on the old binding.

During canonical cutover, affected G1 sessions are marked revoked. A fresh G2 client credential is accepted by trust epoch 2; the old G1 ticket only triggers the safe fallback path.

## 5. Pool lifecycle and failure rebuild

Pool states are `HANDSHAKING`, `READY`, `DRAINING`, `CLOSED` and `FAILED`.

Acquisition:

1. scan for a `READY` connection with the exact composite key and stream capacity;
2. otherwise create a bounded handshake waiter;
3. consume an optional deterministic fault;
4. select ALPN from the strict configured offer list;
5. verify selected ALPN equals both route backend protocol and identity;
6. verify backend certificate ID/fingerprint and upstream SNI coverage;
7. insert the connection into the count/byte-bounded pool and publish backend protocol state.

A protocol/certificate failure raises `PoolProtocolError` before a usable connection is cached. The gateway catches it, discards any partially created connection, records the failure and retries once with a fresh handshake. If the rebuild also fails, the request receives an explicit 502 `PROTOCOL_REBUILD_FAILED`; the validator never returns a guessed or protocol-mismatched response.

Cutover calls `drain_routes` for affected route IDs. Ready idle connections are closed immediately; connections with active streams remain draining and are closed after `close_drained_connections`. `begin_stream` rejects draining/closed/failed connections with `OLD_CONNECTION_NEW_STREAM`.

## 6. Memory bounds

`MemoryLimits` configures multiple containers; the task's four required classes are:

| Class | Container | Policy |
| --- | --- | --- |
| TLS sessions | `TlsSessionStore.records` (`BoundedMap`) | LRU by entries and encoded bytes |
| Connection pool | `ConnectionPool.connections` (`BoundedMap`) | reject overflow/fail closed |
| Waiting handshakes | `HandshakeBoard.waiters` (`BoundedMap`) | reject overflow |
| Backend protocol states | `BackendProtocolRegistry.states` (`BoundedMap`) | LRU |

Each record contributes its canonical JSON byte size, not merely object count. Watermarks track current/high entries and bytes plus evictions/rejections. `memory_probe.py` deliberately uses tiny limits and asserts both cap enforcement and expected eviction/rejection behavior.

Diagnostic event rings are separately bounded and may drop oldest events; business state never grows unbounded.

## 7. Timing and SLO validation

All canonical events use integer logical milliseconds. The three rollout nodes apply revision 2 at 100, 900 and 2600 ms; the final drain checkpoint is 2620 ms, giving the asserted `<= 3000 ms` convergence budget.

The benchmark runs paired rounds for baseline G1 and cutover G2 establishment costs. Each paired sample uses the same seeded noise but the cutover path includes the additional complete-binding, generation-fence and composite-key checks. For every round it computes:

- throughput ratio = cutover throughput / baseline throughput;
- P99 ratio = cutover P99 / baseline P99.

The acceptance gate uses worst-round ratios: throughput `>= 0.80` and P99 `<= 1.10`. A separate wall-clock probe exercises the real Python handshake guard and reports throughput/P50/P99; raw microsecond P99 is treated as scheduling evidence rather than the formal SLO gate.

Chaos uses fixed seeds and a 20 ms logical tick. It interleaves rolling cutover, delayed stale snapshots, handshake faults, old-session replay, cross-tenant ticket replay and continuous Console traffic. Every episode audits response identity/ALPN echoes, pool key consistency and memory watermarks.

## 8. Negative control

`legacy.py` intentionally implements the unsafe design:

- pool key is `(host, port)` only;
- configuration replacement is last-write-wins without revision fencing;
- sessions are not strongly bound to tenant/current generation;
- an existing connection's protocol can be rewritten by a later configuration fragment;
- protocol mismatches produce delivered 502/wrong-protocol outcomes without rebuild.

Its fixed timeline reproduces the incident symptoms and is asserted by `tests/test_legacy_regression.py`. The safe implementation and legacy control share the same deterministic world but never share the unsafe data path.

## 9. Production mapping

For a real proxy, map these validator rules to:

- atomic config snapshots with monotonic revisions and validated consistency;
- `SNICallback`/certificate contexts selected by canonical SNI and generation;
- TLS session cache/ticket keys bound to listener, certificate fingerprint, trust epoch and tenant;
- upstream `tls.Config.NextProtos`, HTTP version selection and connection pool keys containing the full identity tuple;
- pool entries immutable after ALPN negotiation and GOAWAY/drain on generation change;
- bounded session caches, pools, handshake wait queues and backend state registries with explicit byte accounting;
- fail-closed protocol mismatch handling with one fresh reconnect/retry and explicit error if rebuild fails;
- SLO and chaos dashboards using the same ratio and violation counters as this validator.
