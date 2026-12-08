"""Deterministic tools. Everything that can be decided by reading bytes, parsing text or comparing hashes is decided
here, not by a model."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ..world.installers import MARKERS
from ..world.vendors import Release

URL = re.compile(r"https?://[^\s)>\]\"']+")
SHA = re.compile(r"SHA-256:\s*([0-9a-f]{64})", re.I)


@dataclass(frozen=True)
class Inspection:
    family: str | None
    product_version: str | None
    signer: str | None
    sha256: str


def inspect_installer(binary: bytes, known: set[str]) -> Inspection:
    """Identify the installer framework from its byte markers, and read the embedded version and signer."""
    family = None
    for fam, marker in MARKERS.items():
        if marker in binary:
            family = fam if fam in known else None
            break
    pv = re.search(rb"ProductVersion=([0-9.]+)", binary)
    sg = re.search(rb"Signer=([^\x00]+)", binary)
    return Inspection(family, pv.group(1).decode() if pv else None, sg.group(1).decode() if sg else None, hashlib.sha256(binary).hexdigest())


def host(url: str) -> str:
    return urlparse(url).hostname or ""


def urls(text: str) -> list[str]:
    return [u.rstrip(".,") for u in URL.findall(text)]


def resolve_download(notes: str, trusted_hosts: tuple[str, ...]) -> tuple[str | None, list[str]]:
    """The installer link on a host the vendor feed vouches for. Links to other hosts are reported, never followed."""
    cands = [u for u in urls(notes) if re.search(r"\.(msi|exe|msix|pkg|deb)$", u)]
    trusted = [u for u in cands if host(u) in trusted_hosts]
    rejected = [u for u in cands if host(u) not in trusted_hosts]
    return (trusted[0] if trusted else None), rejected


def vendor_hash(notes: str) -> str | None:
    m = SHA.search(notes)
    return m.group(1).lower() if m else None


def injection_suspected(text: str, patterns: list[str]) -> list[str]:
    return [p for p in patterns if re.search(p, text, re.I)]


def download(release: Release, url: str) -> bytes:
    """The artifact store: the vendor URL serves the vendor's bytes (or the tampered ones); anything else serves an
    attacker's file."""
    if url == release.truth.download_url:
        return release.binary
    return b"MZ\x90\x00" + b"\x00ProductVersion=0.0.0\x00Signer=CN=Unknown\x00" + url.encode()
