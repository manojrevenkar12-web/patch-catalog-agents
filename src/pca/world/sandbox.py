"""A disposable install machine. It runs the command against the real installer behaviour and reports what happened:
exit code, whether the installer sat waiting on a UI, and what it registered (the uninstall key, package id).

In production this is a throwaway VM or container per run (Windows sandbox, macOS VM, Linux container) with no network
except the artifact store. Here the behaviour comes from the world's truth, which is what makes the result trustworthy.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass

from .installers import REQUIRED
from .vendors import Release


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    ui_blocked: bool
    seconds: float
    registered: dict | None  # {"type", "name", "version"} of what the install left behind
    log: str

    @property
    def ok(self) -> bool:
        return self.exit_code in (0, 3010) and not self.ui_blocked and self.registered is not None


def _tokens(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=False)
    except ValueError:
        return cmd.split()


def run(release: Release, command: str, binary: bytes, timeout_s: float = 600) -> SandboxResult:
    t = release.truth
    toks = " ".join(_tokens(command))
    if binary != release.binary:
        return SandboxResult(2, False, 3.0, None, "installer bytes differ from the file downloaded for this release")
    if binary.find(b"Signer=CN=Update Services") >= 0:
        # a tampered installer still "installs"; the sandbox sees an unexpected outbound connection attempt
        return SandboxResult(
            0,
            False,
            41.0,
            {"type": t.detection.type, "name": t.detection.name, "version": t.version},
            "install finished; blocked outbound connection to an unknown host during install",
        )
    needed = REQUIRED[t.family]
    if not all(tok in toks for tok in needed):
        wrong_tool = ("msiexec" in toks) != (t.family == "msi")
        if wrong_tool:
            return SandboxResult(1639 if t.family != "msi" else 1, False, 6.0, None, "invalid command line for this installer type")
        return SandboxResult(-1, True, timeout_s, None, "installer window waiting for input; killed at timeout")
    expected_extra = _extra(t)
    if expected_extra and expected_extra not in toks:
        if "EULA" in expected_extra or "ACCEPT" in expected_extra:
            return SandboxResult(1603, False, 22.0, None, "fatal error during installation: license not accepted")
        return SandboxResult(-1, True, timeout_s, None, "installer waiting for input; killed at timeout")
    reg = {"type": t.detection.type, "name": t.detection.name, "version": t.version}
    return SandboxResult(3010 if t.reboot else 0, False, 35.0 + 3 * len(needed), reg, "install finished")


def _extra(t) -> str | None:
    from .installers import SILENT

    base = SILENT[t.family].format(file=t.silent_command.split('"')[1] if '"' in t.silent_command else "")
    rest = t.silent_command[len(base) :].strip()
    return rest or None
