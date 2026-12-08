# 1. Deterministic before model

## Context
An installer's framework, version, signer and hash are in its bytes. Its detection rule and reboot behaviour are what it does when installed. A model reading release notes can only guess these.

## Decision
The inspector, hash and signer checks and a sandbox install decide every field they can. The model reads only the fields that exist only in prose: channel, withdrawal, CVEs, documented extra switches. When the framework table cannot name an installer, a switch-finder agent proposes commands and must verify each in the sandbox.

## Consequences
The "model alone" design publishes wrong versions and detection rules for any vendor whose marketing version differs from the ProductVersion, and guesses silent switches for EXE installers. Letting the model pick switches even with the sandbox works but costs a hung sandbox run per wrong guess.
