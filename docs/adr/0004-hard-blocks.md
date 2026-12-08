# 4. Hard blocks a reviewer cannot override

## Context
Reviewers miss things. In the simulation they catch 90% of what is wrong in a flagged draft, so a tampered installer that is merely flagged still reaches the catalog now and then.

## Decision
A hash that differs from the vendor's published hash, or an outbound connection attempt during the sandbox install, blocks the draft. The decision endpoint refuses to approve it; the vendor must re-issue the release.

## Consequences
No tampered installer was published by the platform in any quarter; without routing and hard blocks, all of them were.
