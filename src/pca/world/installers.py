"""Installer frameworks: how to run each one silently, how it is detected after install, and the bytes that identify
it. These are the real-world conventions (msiexec /qn, NSIS /S, Inno /VERYSILENT, ...); the binaries are synthetic."""

from __future__ import annotations

SILENT = {
    "msi": 'msiexec /i "{file}" /qn /norestart',
    "nsis": '"{file}" /S',
    "inno": '"{file}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-',
    "installshield": '"{file}" /s /v"/qn /norestart"',
    "burn": '"{file}" /quiet /norestart',
    "msix": 'Add-AppxPackage -Path "{file}"',
    "pkg": 'installer -pkg "{file}" -target /',
    "deb": 'apt-get install -y "./{file}"',
    "squirrel": '"{file}" --silent',
}

# The switch tokens a silent run must contain, per family (what the sandbox checks).
REQUIRED = {
    "msi": ["msiexec", "/i", "/qn"],
    "nsis": ["/S"],
    "inno": ["/VERYSILENT"],
    "installshield": ["/s", "/v"],
    "burn": ["/quiet"],
    "msix": ["Add-AppxPackage"],
    "pkg": ["installer", "-pkg"],
    "deb": ["apt-get", "install"],
    "squirrel": ["--silent"],
}

QUIRKS = {
    "msi": ["ACCEPT_EULA=1", "LAUNCHAPP=0", "AUTOUPDATE=0"],
    "nsis": ["/ALLUSERS", "/NCRC"],
    "inno": ["/MERGETASKS=!desktopicon", "/ALLUSERS"],
    "installshield": ['/v"ACCEPT=1"'],
    "burn": ["EULA_ACCEPT=1"],
    "msix": [],
    "pkg": [],
    "deb": [],
    "squirrel": [],
}

# Byte markers that identify each framework inside the binary (the deterministic inspector reads these).
MARKERS = {
    "msi": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    "nsis": b"Nullsoft Install System",
    "inno": b"Inno Setup Setup Data",
    "installshield": b"InstallShield",
    "burn": b".wixburn",
    "msix": b"AppxManifest.xml",
    "pkg": b"xar!",
    "deb": b"debian-binary",
    "squirrel": b"Squirrel.Windows",
}

EXTENSION = {"msi": "msi", "nsis": "exe", "inno": "exe", "installshield": "exe", "burn": "exe", "msix": "msix", "pkg": "pkg", "deb": "deb", "squirrel": "exe"}

DETECTION = {"msix": "appx", "pkg": "pkgutil", "deb": "dpkg"}  # everything else: Windows uninstall registry key


def detection_type(family: str) -> str:
    return DETECTION.get(family, "registry")


def silent_command(family: str, file: str, quirk: str | None) -> str:
    cmd = SILENT[family].format(file=file)
    return f"{cmd} {quirk}" if quirk else cmd
