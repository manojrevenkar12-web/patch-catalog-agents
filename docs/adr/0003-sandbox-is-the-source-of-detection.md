# 3. The sandbox is the source of the detection rule

## Context
Copying last release's detection rule fails silently when a vendor renames its uninstall key or changes framework: endpoints either reinstall forever or report a vulnerable version as patched.

## Decision
Every draft is installed in a disposable machine with the exact command it will publish. The detection rule is what the install registered; the reboot flag is exit code 3010.

## Consequences
One sandbox run per release (about a cent and half a minute in the cost model). Releases whose silent install fails are routed to a person, never published.
