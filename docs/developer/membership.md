# Membership Convergence

This document defines the signed membership model and runtime convergence path.

User behavior is documented in [Network Membership](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/user/membership.md).

## Invariants

| Invariant | Enforcement |
| --- | --- |
| Network names do not authorize | Every dynamic member needs accepted signed admission history. |
| Transport identity is bound | Record public keys must derive their declared peer IDs. |
| Route ownership is explicit | Only signed built-in or granted prefixes compile. |
| Updates are monotonic | `(membership_epoch, sequence)` selects the latest record. |
| Equivocation fails closed | Equal version with unequal payload is rejected. |
| Revocation survives restart | Newer tombstones remain in signed history. |
| Membership is ownerless | A creator may resign without disabling later members. |
| Governance defaults to `any-member` | Every active member may admit or revoke any identity. |
| Provenance is not authority | Revoking an inviter does not revoke its invitees. |
| Dissemination is bounded | Record, page, snapshot, concurrency, and rate limits apply. |

## Record Schema

`SignedMembershipRecord` signs a versioned JSON payload under a domain separator.

| Field | Purpose |
| --- | --- |
| `network_name` | Binds authority to one overlay. |
| `member_peer`, `member_public_key` | Binds the subject peer ID to its key. |
| `issuer_peer`, `issuer_public_key` | Binds the signer peer ID to its key. |
| `membership_epoch`, `sequence` | Monotonic relationship version. |
| `revoked` | Marks a non-expiring authority tombstone. |
| `roles` | Grants overlay or route authority. |
| `route_grants` | Prefixes the member may originate. |
| `issued_at_unix_seconds` | Signed issue time. |
| `expires_at_unix_seconds` | Optional grant deadline. |
| `signature` | Issuer signature over the domain and payload. |

The current record version is `1`.

Portable integer fields are capped at signed 64-bit range for native Nix parity.

## Genesis And Authorization

An explicit root is a self-issued `overlay_member` record.

Its issuer and member peer IDs are equal.

The self-record anchors network history and pairing compatibility.

It does not grant permanent owner powers.

Every active member may issue a later admission or revocation event.

This is the `any-member` governance policy. No peer gains durable owner status
from creating the root record or admitting another member.

Event authorization uses the issuer's state at the event's signed issue time.

Removing an issuer later does not invalidate events accepted while it was active.

### Compatibility Mode

Older histories may not contain an explicit self-record.

For those histories, configured issuers remain trust roots as a compatibility rule.

Once any explicit self-record exists, only explicit roots anchor trust.

Receiver-side pairing rejects implicit multi-issuer migration into that strict mode.

### Security Consequence

Compromise of one active member grants network-wide admission and revocation
authority. It does not expose another member's private identity key.

Recovery requires another active member to revoke the compromised identity.
Shared membership keys must be rotated separately when their secrecy is in doubt.

## Ledger Merge

Equal-version equivocation is scoped by:

```text
(issuer_peer, member_peer)
```

The effective state for each member is ordered by:

```text
(membership_epoch, sequence)
```

Merge runs transactionally against a cloned record set.

The forwarder builds one private authorization snapshot from a single evaluated
ledger and timestamp. Routes, transport IDs, and packet admission are replaced
together only after validation succeeds. Retained history and packet replay state
are owned separately; rejected preparation leaves live forwarding unchanged.

The evaluated membership view is retained beside forwarding authority for DNS to borrow.
It is excluded from routing-policy equality: provenance-only changes advance the
membership-view revision, not packet authorization revision.

| Comparison | Result |
| --- | --- |
| New distinct signed event | Retain as bounded audit history. |
| Higher target version | Replace the target's effective state. |
| Lower target version | Keep as history without changing effective state. |
| Version and payload match | Count as already known. |
| Version matches, payload differs | Return `ConflictingRecordVersion`. |
| Record exceeds bounds | Reject the full merge. |
| Issuer was inactive at issue time | Reject incoming authority. |
| Active issuer revokes an absent target | Accept and retain the orphan tombstone. |

Concurrent target events use revoked-first safety and stable signer/signature tie-breaks.

### Signed Time

Authorization is evaluated at each event's signed issue time.

| Incoming Time | Handling |
| --- | --- |
| At or before local time | Validate and apply normally. |
| Up to 60 seconds ahead | Validate against the bounded horizon and retain. |
| Retained but not yet due | Exclude from effective membership until local time reaches it. |
| More than 60 seconds ahead | Reject with `IssuedInFuture`. |

The runtime revision advances when a retained event becomes effective.

This refreshes forwarding, DNS, routes, and capabilities without another merge.

### Runtime Refresh Window

The forwarder owns the evaluated ledger and its next signed-time boundary.
An unchanged timer refresh can reuse that evaluation inside its validity window.

| Event | Action |
| --- | --- |
| Time inside the evaluated window | Reuse authority; still deliver pending authorization-change notification. |
| Record issue or expiry boundary reached | Reevaluate and update revisions when the derived state changes. |
| Time before the last evaluation | Reevaluate, preserving existing clock-rollback semantics. |
| Successful merge, restore, or reconfiguration | Replace authority and its refresh window together. |
| Rejected update | Preserve the committed authority and window. |

All retained records contribute boundaries, including inactive historical records.
Incoming records and public explicit prune calls still follow full validation.
This avoids repeated timer work without skipping ingestion checks or deleting history.

### Signed-Time Threat Model

A signature authenticates the signer and payload. It does not prove when the
signer created that payload.

`issued_at_unix_seconds` is signer-controlled. The 60-second future bound limits
clock skew and forward dating, but it cannot detect backdating.

Example:

1. Peer `P` is active at time `T1`.
2. Another member revokes `P` at time `T2`.
3. The holder of `P`'s key later signs an event that claims time `T1`.
4. A receiver sees the event for the first time after `T2`.
5. The receiver may accept it because `P` was active at the claimed time.

This follows from three protocol properties:

| Property | Consequence |
| --- | --- |
| Offline merge | A node can validate history without an online authority. |
| Partition tolerance | Events may arrive long after their claimed issue time. |
| Deterministic replay | Arrival order does not define authorization. |

The `any-member` policy therefore assumes cooperative active identities.
Compromise of one active identity can disrupt network-wide membership.

Recovery requires all applicable actions:

1. Revoke the compromised identity and remove any static authorization.
2. Rotate the shared membership key to cut off old discovery scope.
3. Inspect retained records for admissions and revocations from that identity.
4. Issue corrective records at higher target epochs where required.

Membership-key rotation does not erase malicious records already accepted into
the signed ledger.

Stronger creation-time guarantees require another protocol component:

| Option | Added Requirement |
| --- | --- |
| Witnessed hash chain | Peers agree on observed event frontiers. |
| Transparency log | An append-only service provides inclusion ordering. |
| Quorum authorization | Multiple active identities approve each change. |
| Forward-secure keys | Old signing periods cannot be recreated later. |

## Expiry and Revocation

Expiry removes a record from the effective graph without deleting signed history.

That retained latest record prevents an older grant from reviving after restart.

Revocation records must have:

| Field | Required Value |
| --- | --- |
| `revoked` | `true` |
| `roles` | empty |
| `route_grants` | empty |
| `expires_at_unix_seconds` | absent |

Revocation changes only the target member's effective state.

Previously admitted descendants remain active.

An authorized revocation remains valid without the target's older admission record.
This permits bounded history to retain the security-relevant tombstone alone.

Re-admission requires a membership epoch above the revoked or expired epoch.

## Audit Projection

Live daemon lists and snapshots borrow the forwarder's committed effective view.
Audit history is evaluated on demand at that view's evaluation time, not at the
request's wall-clock time. Timer/merge commits advance the membership view.

| Surface | Time Semantics |
| --- | --- |
| Live daemon membership and provenance | Committed forwarding evaluation. |
| Snapshot `observed_at_unix_seconds` | Time of the snapshot request. |
| Public record-based inventory constructors | Explicit time supplied by the caller. |

Lists and snapshots share rendering, hostname precedence, ordering, and bounds
where applicable. Inactive history remains audit information, not admission authority.

Peer inventory projects accepted ledger history without exposing signatures or
raw records.

`membership_views_at` derives audit details and effective membership from one
validated ledger evaluation per inventory request. Public audit-only and
effective-only constructors remain available and preserve their behavior.

| Field | Meaning |
| --- | --- |
| `state` | Current signed-ledger state. |
| `effective_inviter` | Issuer of the current admission epoch. |
| `original_inviter` | Issuer of the first accepted admission. |
| `admitted_at_unix_seconds` | Current admission record time. |
| `original_admitted_at_unix_seconds` | First admission record time. |
| `state_changed_at_unix_seconds` | Effective grant, expiry, or tombstone record time. |

Revoked members are omitted from the shared peer inventory used by the CLI and
Android snapshots. Static metadata and cached hostnames do not restore a row.

Expired and inactive members remain diagnostic inventory entries without derived
remote routes. Operationally authorized rows sort before inactive history.

The internal signed ledger still enforces revocation independently of peer-list
visibility. A higher-epoch admission restores a revoked identity to the inventory.

## Pairing Admission

Code pairing returns the joiner grant plus a bounded authorization proof.

The response is accepted only when that path reaches a local trust anchor.

The proof includes historical authorizers and their current tombstones.

A joiner therefore does not resurrect a creator that already resigned.

Both sides merge the same signed history before applying forwarding and TUN changes.

Native pairing artifacts retain that history instead of flattening it into static peers.

Pairing a revoked peer again advances its epoch and creates explicit re-admission.

## Connected-Peer Dissemination

Capabilities advertise a deterministic snapshot digest and bounded inline sample.

A digest mismatch starts `/p2p-vpn/control/1` page requests.

```text
capability snapshot differs
  -> request cursor 0
  -> validate page scope and cursor
  -> request next cursor
  -> verify total count and final digest
  -> merge the complete snapshot once
```

Partial pages never mutate membership.

A snapshot change restarts from cursor zero up to the configured bound.

Self-resignation needs one final control-plane exchange after local data-plane
authorization is removed:

```text
capture connected active members
  -> commit and persist the local tombstone
  -> advertise the new snapshot to captured members
  -> serve bounded pages to active ledger members
  -> reject the departed peer after receivers retain its tombstone
```

The page exception authorizes only active identities in the signed ledger.

`Forwarder::authorizes_membership_sync` uses committed membership, including
committed expiry and revocation. It does not reevaluate history at request time.
Normally authorized configured peers retain their existing sync access.

It does not restore packet, route, service, pairing, or mutation authority to the
resigned node. A fully isolated resignation remains durable but cannot converge
until another member becomes reachable.

| Bound | Value |
| --- | --- |
| Retained records | 256 |
| Encoded record | 12 KiB |
| Records per control page | 8 |
| Control frame | 16 KiB |
| Aggregate sync bytes | 3 MiB |
| Concurrent peer syncs | 4 |
| Snapshot restarts | 3 |
| Failed-peer retry delay | 30 seconds |
| Page requests per peer per second | 256 |

The aggregate byte limit is `record count * maximum encoded record size`.

## Pre-Authorization Connections

Unknown transport identities receive one bounded membership probe.

The block list applies after the secure transport identifies the remote peer.

| Bound | Policy |
| --- | --- |
| Active probes | One per peer; a direct path may replace a relayed path. |
| Authorization deadline | 30 seconds. |
| Rejection backoff | 30 seconds, doubling to 10 minutes. |
| Backoff reset | 30 minutes without another rejection. |
| Retained peer state | 1,024 entries with oldest-entry eviction. |
| Successful authorization | Clear the block and failure history immediately. |

An active join may temporarily admit peers in its bounded mDNS candidate set.

An open inviter must admit unknown peers until the pairing protocol authenticates them.

## Kademlia Dissemination

Kademlia publishes at most eight records in a 64 KiB bundle.

The local authorization proof is prioritized before other records.

| Property | Rule |
| --- | --- |
| DHT key | Network and optional membership-tag scoped. |
| Bundle | Versioned JSON with network and membership scope. |
| Authority | None until every signature and trust edge validates. |
| Purpose | Bootstrap authorization discovery and convergence acceleration. |
| Complete history | Retrieved from authenticated connected-peer paging. |

Public DHT writers cannot authorize themselves by publishing a matching network name.

Invalid bundles increment rejection metrics and do not partially merge.

## Runtime Reconciliation

An accepted record update changes these runtime surfaces:

1. `Forwarder` recomputes transport peers and authorized routes.
2. Post-commit `OverlayMembership` refreshes copy the forwarder's authorized peer set.
3. `TunRuntimeConfig` copies committed forwarding routes and reconciles kernel routes transactionally.
4. Local control capabilities publish the new snapshot digest.
5. DNS borrows committed effective membership and publishes an immutable zone replacement.

Post-commit refreshes include restore, pairing-response installation, capability
updates, DHT updates, paged sync, and expiry. They retain local identity inclusion
and independently derive the configured infrastructure allowlist.

Prepared pairing, enrollment recovery, and revocation copy the authorized peer set
from their `ForwarderUpdate` before applying routes. Prepared and committed views
share the same constructor; infrastructure peers remain separate from overlay authority.

Live route reconciliation does not evaluate the ledger or read the clock. It copies
committed forwarding routes, excludes local-owned routes, and preserves local TUN
address configuration. Failed route application leaves the installed snapshot unchanged.

Prepared TUN views copy routes from `ForwarderUpdate` rather than reevaluating history.
Public record-based constructors remain unchanged.

Pairing computes its command delta against the installed TUN snapshot immediately
before applying it. It permits local-address additions and remote-route withdrawal,
but rejects identity/MTU changes and removal of local addresses.

Adding a preferred local address also updates the source of retained routes.
Rollback restores old routes and sources before deleting newly added local addresses.

Kernel route commands have inverse operations for rollback.

Route conflicts abort before a new forwarding state is committed.

Local revoke and resign requests use the same staged route transaction.

Successful mutations persist state and advertise new capabilities immediately.

## State Envelope Compatibility

The daemon-owned membership state file is not a user configuration file.
Its top-level schema is strict so unsupported authority cannot be silently ignored.

| Input | Loader Behavior |
| --- | --- |
| Version `1` | Read the legacy membership ledger; hostname records may be absent. |
| Version `2` | Read membership and hostname records. |
| Version `3` | Checkpoint-aware loader validates active-only snapshot and protected capability. The legacy runtime loader rejects it. |
| Unsupported version | Fail closed without rewriting the file. |
| Unknown top-level field | Fail closed without falling back to legacy authority. |

Do not add checkpoint authority to a version-1 or version-2 envelope, or strip
unknown authority fields to make an older binary accept the file. Legacy writers
also reject unsupported saved authority rather than overwriting it.

### Active-Only Storage

Version `3` stores the selected snapshot, compatible current hostname claims,
pinned anchor, and private capability in one atomic file. It contains no old
admissions, inviter chain, removed-device profile, or revocation archive.

| Boundary | Contract |
| --- | --- |
| Permissions | Owner-only regular file; parent is real and not group/other writable. |
| Scope | Expected network name and local identity must match. |
| Explicit authority | Configured secret or pairing anchor must match saved authority. |
| Validation | Verify snapshot MAC, canonical roster, bounds, and subject-signed names. |
| Replacement | Validate first; sync temporary file, rename, then sync directory. |
| Late sync failure | Report visible replacement with uncertain durability; preserve selected authority and retry. |
| Rank rollback | Refuse a lower-ranked replacement. |
| Name rollback | Refuse older/missing names for surviving admission incarnations. |
| Restart | Restore as `ResyncRequired`, not immediately participating. |
| Credential rotation | Never silently replace a committed anchor or capability. |

The private capability is not user configuration and must not appear in public
config exports, debug output, peer inventories, or logs. Authenticated formation
and migration provision this authority; absence is not permission to invent it.

Checkpoint saves do not silently accept unsupported directory synchronization.
Each instance must have one serialized state writer; atomic rename alone does
not serialize multiple independent daemon processes.

The checkpoint-aware store is tested but runtime activation is not enabled yet.
Do not manually rewrite an operational ledger into this format.

```sh
nix develop -c cargo test --locked --lib runtime::membership_store
```

Storage tests cover legacy dispatch/downgrade rejection, scope and credential
pins, corrupt input, rollback, atomic directory-sync failure/retry, re-admission,
self-resignation, and 128 durable churn cycles without retained device history.

## Restart Order

Startup order matters because `p2p-vpn up` installs file-backed routes first.

The CLI supplies the exact TUN snapshot whose commands it successfully installed.
Android supplies the supervisor's reserved per-network snapshot on each activation.
Startup validates interface metadata before starting packet-reader work.

```rust
RuntimePlatform::new(packet_io, route_controller)
    .with_installed_tun(installed_snapshot)
```

- Installed routes remain the delta baseline even if their signed grants expire during startup.
- Desired routes and overlay membership use the forwarder's committed authorization.
- Persisted pairing/membership restoration reconciles from installed state before normal forwarding starts.
- Existing library entry points remain available; omitting the snapshot retains config-derived compatibility behavior.

External integrations that install routes should provide their successful snapshot.
The runtime cannot infer an external route controller's actual state from configuration.

```text
capture installed TUN snapshot
  -> restore prepared/applied pairing enrollments
  -> update the TUN snapshot for pairing changes
  -> load learned membership history
  -> reconcile learned kernel routes
  -> persist the canonical history
  -> begin normal swarm processing
```

The installed snapshot must represent actual kernel state.

Building it from already-restored membership would skip required route commands.

## Persistent Format

`MembershipStateStore` writes versioned JSON:

```json
{
  "version": 2,
  "network_name": "lab",
  "local_peer": "12D3KooW...",
  "records": [],
  "hostname_records": []
}
```

| Property | Enforcement |
| --- | --- |
| File type | Regular file only; symlinks rejected. |
| File mode | Group and other permission bits rejected. |
| Size | Bounded from record limits plus a 64 KiB envelope allowance. |
| Scope | Network name and local peer must match. |
| Records | Full history validates before return. |
| Trust recovery | Signed self-roots may extend anchors only during local state restore. |
| Hostnames | Latest peer-signed mutable name per identity validates before return. |
| Replacement | Owner-only temporary file, fsync, atomic rename. |
| Directory durability | Parent directory is synced after rename. |
| Unknown version | Startup fails closed. |

Version 1 remains readable and loads with no mutable hostname records.

Legacy histories without a self-record retain their configured issuer anchors.

No migration rewrites signed payloads. The first explicit self-record switches
the history to strict explicit-root validation.

Older delegated pairing profiles may contain only the inviter-issued local grant.
Their protected state cache can contain the previously accepted genesis proof.

Startup restores those signed self-roots before merging the cached ledger.
Ordinary network merges cannot introduce a self-root through this recovery path.

The persistence revision changes when retained membership or hostname records
change.

Runtime saves are skipped while that revision remains unchanged.

## NixOS Persistence

The module always supplies these native-instance paths:

| State | Path |
| --- | --- |
| Pairing | `/var/lib/p2p-vpn/<name>/pairing-state.json` |
| Membership | `/var/lib/p2p-vpn/<name>/membership-state.json` |

Read-only module outputs expose both resolved paths for evaluation tests.

Declarative `memberRecords` supply the initial trust anchors after deployment.

Protected persisted state can restore an accepted explicit genesis omitted by an
older minimal pairing artifact.

Learned records remain mutable service state and never rewrite the Nix source.

This preserves Nix evaluation purity while supporting offline restart recovery.

Declarative `peers` authorize legacy identities with no signed history.

Once an identity has signed history, effective ledger state takes precedence:

| Signed State | Static Peer Result |
| --- | --- |
| Active overlay grant | Authorized. |
| Revoked | Denied. |
| Expired | Denied. |
| Inactive | Denied. |

This precedence is shared by forwarding, routes, DNS, and runtime admission.
Static address metadata does not bypass a tombstone.

### Local Operational View

`EffectiveMembership::authorization_for` supplies the shared operational policy.
It borrows evaluated signed membership without changing or discarding audit history.

| Local State | Remote Operational Result |
| --- | --- |
| No signed history | Configured peers and active signed overlay members are eligible. |
| Active overlay grant | Same static/signed precedence applies. |
| Revoked, expired, or inactive | Neither configured nor signed remote peers are authorized. |

Local addresses and self-identification remain available for administration.
An unconfigured identity without an active signed overlay grant is not authorized.

Routes, DNS names and addresses, packet admission, runtime membership, and inventory
ordering use this view. Inventory still retains network-wide membership state;
an active audit row does not imply the local node can communicate with that member.

The forwarder derives its packet allowlist from its evaluated transport-peer map.
It does not independently replay the ledger to build that second allowlist.

Both `AuthorizedPeers` configuration constructors evaluate signed history and local
eligibility. `try_from_config` returns validation errors; `from_config` preserves
its infallible signature but returns an empty allowlist for invalid input.

## Observability

### Status Views

| View | Membership Evidence |
| --- | --- |
| `peers --instance NAME` | Local, static, and effective signed members with derived addresses. |
| `daemon-capabilities` | Local record count and snapshot inventory. |
| `daemon-peers` | Effective peer validation. |
| `daemon-routes` | Derived route owner and resolution. |
| `daemon-paths` | Direct or relay path selected for each member. |

### Metrics

| Group | Metrics |
| --- | --- |
| Paging | Requests, pages, restarts, completions, failures. |
| Merge | Accepted control and Kademlia records. |
| Persistence | Loads, saves, record totals, and failures. |
| Routing | Route, path, and packet-drop counters. |

Persistence metric names are listed in [User Operations](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/user/operations.md).

### Structured Events

| Event Prefix | Use |
| --- | --- |
| `membership_record_page_*` | Request and page-level diagnosis. |
| `membership_record_sync_*` | Full-snapshot completion or failure. |
| `membership_state_*` | Startup load and atomic persistence. |
| `membership_authorization_*` | Expiry or trust-graph refresh. |
| `membership_probe_peer_quarantined` | Rejected peer, reason, failure count, and retry delay. |
| `membership_probe_peer_unblocked` | Expired quarantine or active pairing exception. |
| `membership_probe_peer_authorized` | Signed membership or infrastructure authorization. |

Secrets are never included in membership events.

## Test Layers

| Layer | Coverage |
| --- | --- |
| Membership unit tests | Signatures, bounds, flat authorization, conflict, expiry, and re-admission. |
| Control unit tests | Snapshot stability, cursor validation, frame-sized pages. |
| Runner unit tests | Atomic merge, sync retry, persistence, route restore. |
| Pairing tests | Authorization proofs, departed creators, and receiver anchor checks. |
| Nix evaluation | Native records and durable state wiring. |
| Four-VM convergence | Delegated admission, arbitrary revocation, inviter survival, resignation, re-admission, restart, relay, and movement. |

Run the convergence proof:

```sh
nix build --no-link \
  .#checks.x86_64-linux.nixos-vm-membership-convergence \
  -L
```

The topology and assertions are documented in [Testing](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/developer/testing.md).
