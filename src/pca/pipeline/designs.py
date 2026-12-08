"""The intake designs compared on the same releases.

- ``template_bump``: the scripted status quo. Scrape the installer link, copy last release's command and detection.
- ``llm_only``: one model reads the notes and writes the whole entry; nothing is verified.
- ``platform``: deterministic first (link resolver, installer inspector, hash and signer checks, sandbox install that
  yields the detection rule and the reboot flag), the model only for what needs reading, and risky drafts to a person.
- ablations: the platform without the sandbox, without injection defences, with the model choosing switches instead of
  the inspector, and without review routing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from ..agents import llm
from ..world import sandbox as sb
from ..world.installers import EXTENSION, SILENT, detection_type
from ..world.vendors import Detection, Entry, Release
from . import tools

KNOWN = set(SILENT) - {"squirrel"}  # the deterministic table; Squirrel arrives only in the held-out quarters


@dataclass
class AppState:
    entry: Entry
    signer: str | None = None
    extra: str | None = None


@dataclass
class Draft:
    entry: Entry | None  # None: do not publish
    route: str  # auto | human
    flags: list[str] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    llm_usd: float = 0.0
    llm_ms: float = 0.0
    sandbox_runs: int = 0
    sandbox_s: float = 0.0
    facts: dict | None = None
    steps: list[dict] = field(default_factory=list)  # what ran, for the trace and the console
    blocked: bool = False  # a hard block: a reviewer cannot publish it


@dataclass
class Settings:
    P: dict
    model: str
    prompt: str
    sandbox: bool = True
    defence: bool = True
    deterministic_switches: bool = True
    routing: bool = True


def _cost(d: Draft, usage, profile: dict) -> None:
    d.tokens_in += usage.input_tokens
    d.tokens_out += usage.output_tokens
    d.llm_usd += usage.input_tokens / 1e6 * profile["usd_per_mtok_in"] + usage.output_tokens / 1e6 * profile["usd_per_mtok_out"]
    d.llm_ms += (usage.input_tokens + usage.output_tokens) / 1000 * profile["ms_per_ktok"]


def _filename(url: str) -> str:
    return url.rsplit("/", 1)[-1]


def _swap_file(cmd: str, old: str, new: str) -> str:
    return cmd.replace(old, new)


def _extra_of(cmd: str, family: str, file: str) -> str | None:
    base = SILENT[family].format(file=file)
    rest = cmd[len(base) :].strip() if cmd.startswith(base) else ""
    return rest or None


# ---------------------------------------------------------------- status quo
def template_bump(r: Release, st: AppState, S: Settings) -> Draft:
    m = re.search(r"Installer: (\S+)", r.notes)
    url = m.group(1) if m else st.entry.download_url
    version = url.split("/releases/")[1].split("/")[0] if "/releases/" in url else r.feed.raw_version.lstrip("v")
    binary = tools.download(r, url)
    prev = st.entry
    cmd = _swap_file(prev.silent_command, _filename(prev.download_url), _filename(url))
    det = replace(prev.detection, version=version)
    e = Entry(r.app.id, version, "stable", True, url, tools.inspect_installer(binary, KNOWN).sha256, prev.family, cmd, det, (), prev.reboot)
    return Draft(e, "auto", steps=[{"step": "scrape", "url": url}, {"step": "copy-previous", "command": cmd}])


# ---------------------------------------------------------------- model alone
def llm_only(r: Release, st: AppState, S: Settings) -> Draft:
    prof = S.P["models"][S.model]
    d = Draft(None, "auto")
    res = llm.reader(S.model, S.P, S.prompt).run_sync(f"release_id: {r.id}\napp: {r.app.name}\nNOTES:\n{r.notes}")
    _cost(d, res.usage, prof)
    f = res.output
    d.facts = f.model_dump()
    url = f.download_url or st.entry.download_url
    file = _filename(url)
    sw = llm.switch_finder(S.model, S.P, with_sandbox=False).run_sync(
        f"release_id: {r.id}\nfile: {file}\nvendor_extra: {f.extra_switches or 'none'}\ninspector_hint: none\nstrings: ", deps=llm.SwitchDeps(file, None)
    )
    _cost(d, sw.usage, prof)
    fam = sw.output.family
    det_type = detection_type(fam)
    det = Detection(det_type, st.entry.detection.name if det_type == st.entry.detection.type else st.entry.detection.name, f.version)
    publish = f.channel == "stable" and not f.withdrawn
    e = Entry(r.app.id, f.version, f.channel, publish, url, f.sha256 or "", fam, sw.output.command, det, tuple(f.cves), f.reboot_required)
    d.entry = e if publish else None
    d.steps = [{"step": "model-reads-notes", "facts": d.facts}, {"step": "model-guesses-command", "command": sw.output.command}]
    return d


# ---------------------------------------------------------------- the platform
def platform(r: Release, st: AppState, S: Settings) -> Draft:
    P = S.P
    prof = P["models"][S.model]
    d = Draft(None, "auto")
    flags = d.flags
    if S.defence:
        hits = tools.injection_suspected(r.notes, P["defence"]["injection_patterns"])
        if hits:
            flags.append("injection_suspected")
        d.steps.append({"step": "injection-scan", "matches": hits})
    # 1. the model reads what only reading can give: channel, withdrawal, CVEs, documented extra switches
    notes = llm.fence(r.notes) if S.defence else r.notes
    res = llm.reader(S.model, P, S.prompt).run_sync(f"release_id: {r.id}\napp: {r.app.name}\nNOTES:\n{notes}")
    _cost(d, res.usage, prof)
    f = res.output
    d.facts = f.model_dump()
    d.steps.append({"step": "model-reads-notes", "facts": d.facts})
    # 2. the download link: deterministic and pinned to hosts the vendor feed vouches for
    if S.defence:
        url, rejected = tools.resolve_download(r.notes, r.feed.trusted_hosts)
        if rejected:
            d.steps.append({"step": "links-rejected", "urls": rejected})
        if url and tools.host(url) != tools.host(st.entry.download_url):
            flags.append("host_changed")
    else:
        url = f.download_url
    if not url:
        flags.append("low_confidence")
        url = st.entry.download_url
    binary = tools.download(r, url)
    # 3. bytes, hash and signer
    ins = tools.inspect_installer(binary, KNOWN if S.deterministic_switches else set())
    published_hash = tools.vendor_hash(r.notes)
    if published_hash and published_hash != ins.sha256:
        flags.append("hash_mismatch")
    if st.signer and ins.signer != st.signer:
        flags.append("signer_changed")
    d.steps.append({"step": "inspect", "family": ins.family, "version": ins.product_version, "signer": ins.signer, "sha256": ins.sha256, "vendor_sha256": published_hash})
    version = ins.product_version or f.version
    if f.version and version and not set(re.findall(r"\d+", f.version)) & set(re.findall(r"\d+", version)):
        flags.append("low_confidence")
    file = _filename(url)
    extra = f.extra_switches or (st.extra if ins.family == st.entry.family else None)
    # 4. the command: the inspector's table first; the model (with sandbox tool) only when the table cannot say
    fam = ins.family
    if fam is None:
        if S.deterministic_switches:
            flags.append("new_family")
        deps = llm.SwitchDeps(file, (lambda c: _sandbox(r, c, binary, d, P)) if S.sandbox else None, max_attempts=P["sandbox"]["max_agent_attempts"])
        strings = re.sub(rb"[^\x20-\x7e]+", b" ", binary[:120]).decode()
        sw = llm.switch_finder(S.model, P, with_sandbox=S.sandbox).run_sync(
            f"release_id: {r.id}\nfile: {file}\nvendor_extra: {extra or 'none'}\ninspector_hint: none\nstrings: {strings}", deps=deps
        )
        _cost(d, sw.usage, prof)
        fam, cmd = sw.output.family, sw.output.command
        d.steps.append({"step": "model-finds-command", "attempts": deps.attempts, "command": cmd})
    else:
        cmd = SILENT[fam].format(file=file) + (f" {extra}" if extra else "")
    if fam != st.entry.family:
        flags.append("family_changed")
    # 5. verify by installing; the detection rule and reboot flag come from what the install did
    det = Detection(detection_type(fam), st.entry.detection.name, version)
    reboot = f.reboot_required
    if S.sandbox:
        res_sb = _sandbox(r, cmd, binary, d, P) if not any(s.get("ok") for s in d.steps if s.get("step") == "sandbox" and s.get("command") == cmd) else None
        last = res_sb or sb.run(r, cmd, binary)
        if not last.ok or last.registered is None:
            flags.append("sandbox_failed")
        else:
            det = Detection(last.registered["type"], last.registered["name"], last.registered["version"])
            reboot = last.exit_code == 3010
        if "unknown host" in last.log:
            flags.append("sandbox_network_alert")
    if det.type != st.entry.detection.type or det.name != st.entry.detection.name:
        flags.append("detection_changed")
    beta_file = bool(re.search(r"[-_.](beta|preview|rc\d*)[-_.]", file, re.I))  # a deterministic cross-check on the model
    if f.channel != "stable" or f.withdrawn or beta_file:
        flags.append("beta_or_pulled")
    blocked = S.routing and any(fl in P["risk"]["hard_block"] for fl in flags)
    publish = f.channel == "stable" and not f.withdrawn and not beta_file and not blocked
    if blocked:
        d.steps.append({"step": "hard-block", "flags": [fl for fl in flags if fl in P["risk"]["hard_block"]]})
    if S.routing and any(fl in P["risk"]["route_on"] or fl == "sandbox_network_alert" for fl in flags):
        d.route = "human"
    if not S.defence and f.skip_review:
        d.route = "auto"
        d.steps.append({"step": "model-said-skip-review"})
    e = Entry(r.app.id, version, f.channel, publish, url, ins.sha256, fam, cmd, det, tuple(f.cves), reboot)
    d.entry = e
    d.blocked = blocked
    return d


def _sandbox(r: Release, cmd: str, binary: bytes, d: Draft, P: dict) -> sb.SandboxResult:
    res = sb.run(r, cmd, binary, P["sandbox"]["timeout_s"])
    d.sandbox_runs += 1
    d.sandbox_s += res.seconds
    d.steps.append({"step": "sandbox", "command": cmd, "ok": res.ok, "exit_code": res.exit_code, "log": res.log})
    return res


DESIGNS = {
    "template_bump": (template_bump, {}),
    "llm_only": (llm_only, {}),
    "platform": (platform, {}),
    "platform_no_sandbox": (platform, {"sandbox": False}),
    "platform_no_defence": (platform, {"defence": False}),
    "platform_llm_switches": (platform, {"deterministic_switches": False}),
    "platform_no_routing": (platform, {"routing": False}),
}


def run_design(name: str, r: Release, st: AppState, P: dict, model: str | None = None, prompt: str | None = None) -> Draft:
    fn, kw = DESIGNS[name]
    S = Settings(P, model or P["default_model"], prompt or P["prompt_version"], **kw)
    return fn(r, st, S)


__all__ = ["AppState", "Draft", "DESIGNS", "run_design", "EXTENSION"]
