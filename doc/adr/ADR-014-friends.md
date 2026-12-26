# ADR-014: Require mutual consent for a single direct conversation

**Status:** Accepted
**Origin:** Contemporary
**Decision date:** 2026-12-26
**Recorded:** 2026-12-26

## Context

Invitation lineage grants network membership. It does not record consent to chat.
Two devices could each start a different one-to-one repository. The first
message could then land in a repository the recipient had never joined.

## Decision

Persist a single friendship per sorted pair of account identifiers in the
private directory. Device-signed operations cover the peer, action, request
and proposed conversation. A crossed application remains pending. Only the
recipient can approve the current application. The first committed approval
binds the pair to a single repository. Other devices use that same repository.

Deliver pending requests through the existing request list. Refresh account
snapshots periodically and ignore older revisions. Check the current relation
in the native send path as well as the composer. Keep self conversations
independent. Preserve old repositories without automatically granting consent.

## Consequences

The directory learns the contact graph, request status and repository IDs.
Message content and files stay on the peer network. Offline devices learn
changes on reconnect. If authorization becomes stale, direct sends fail
closed. Both participants need compatible clients for these guarantees.
The directory cannot provide historical messages if all peers are offline.
