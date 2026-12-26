"""Security rules, based on Docker's build guidance and the CIS Docker Benchmark."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass

from .parser import Instruction, Stage, parse, stages

SEVERITIES = ("low", "medium", "high")
SECRET_NAME = re.compile(r"passw(?:or)?d|secret|token|api_?key|private_?key|credential", re.I)
PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
INSECURE_DOWNLOAD = re.compile(
    r"\bcurl\b[^|;&]*\s(?:-k|--insecure)\b|\bwget\b[^|;&]*--no-check-certificate|--trusted-host\b"
    r"|--allow-unauthenticated\b|strict-ssl\s+false")
REMOTE_PORTS = {"22": "SSH", "23": "Telnet", "2375": "unencrypted Docker API", "3389": "RDP"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line: int
    title: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


def audit(text: str) -> list[Finding]:
    build = stages(parse(text))
    if not build:
        raise ValueError("no FROM instruction found")
    findings = [f for check in CHECKS for f in check(build)]
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.line, f.rule))


def _each(build: list[Stage], *names: str) -> Iterator[Instruction]:
    for stage in build:
        yield from (i for i in stage.instructions if i.name in names)


def base_image(build: list[Stage]) -> Iterator[Finding]:
    aliases: set[str] = set()
    for stage in build:
        image = stage.image
        local = image.lower() in aliases or image == "scratch" or image.startswith("$")
        if not local and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1].partition(":")[2]
            if tag in ("", "latest"):
                yield Finding("DF001", "medium", stage.line, f"Base image '{image}' has no fixed version",
                              "Pin a version tag, or better a digest (image@sha256:...).")
        if stage.alias:
            aliases.add(stage.alias)


def runs_as_root(build: list[Stage]) -> Iterator[Finding]:
    """Only the final stage ends up in the image, but it may inherit USER from an earlier stage."""
    by_alias = {s.alias: s for s in build if s.alias}
    stage, visited = build[-1], set()
    line = stage.line
    while stage and id(stage) not in visited:
        visited.add(id(stage))
        users = [i for i in stage.instructions if i.name == "USER"]
        if users:
            user = users[-1].value.split(":")[0].strip()
            if user in ("root", "0"):
                yield Finding("DF002", "high", users[-1].line, "Container runs as root",
                              "Switch to an unprivileged user in the last USER instruction.")
            return
        if "nonroot" in stage.image:
            return
        stage = by_alias.get(stage.image.lower())
    yield Finding("DF002", "high", line, "Container runs as root (no USER instruction)",
                  "Create an unprivileged user and add USER before CMD or ENTRYPOINT.")


def secrets_in_layers(build: list[Stage]) -> Iterator[Finding]:
    for item in _each(build, "ENV", "ARG"):
        if "=" in item.value:
            pairs = re.findall(r"([\w.-]+)=(\"[^\"]*\"|'[^']*'|\S*)", item.value)
        else:
            name, _, value = item.value.partition(" ")
            pairs = [(name, value)]
        for name, value in pairs:
            value = value.strip("\"' ")
            # ARG without a default still ends up in the image history once it is passed.
            leaks = item.name == "ARG" or (value and not value.startswith("$"))
            if SECRET_NAME.search(name) and leaks and not name.upper().endswith(("_FILE", "_PATH")):
                yield Finding("DF003", "high", item.line, f"{item.name} '{name}' stores a secret in the image",
                              "Use 'RUN --mount=type=secret' at build time or inject it at run time.")


def risky_commands(build: list[Stage]) -> Iterator[Finding]:
    for item in _each(build, "RUN"):
        if PIPE_TO_SHELL.search(item.value):
            yield Finding("DF004", "high", item.line, "Downloaded script is piped into a shell",
                          "Download it, verify a checksum or signature, then run it.")
        if INSECURE_DOWNLOAD.search(item.value):
            yield Finding("DF005", "high", item.line, "Certificate or signature checks are disabled",
                          "Install the missing CA certificate instead of skipping verification.")
        if re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b", item.value):
            yield Finding("DF006", "medium", item.line, "Files are writable for everyone",
                          "Grant only the needed access, e.g. COPY --chown and mode 755.")
        if re.search(r"\bsudo\b", item.value):
            yield Finding("DF007", "low", item.line, "sudo is used during the build",
                          "RUN already executes as the current USER. Avoid installing sudo.")
        if re.search(r"\bapt(?:-get)?\b[^;&|]*\binstall\b", item.value):
            if "--no-install-recommends" not in item.value:
                yield Finding("DF008", "low", item.line, "apt installs recommended packages",
                              "Add --no-install-recommends to keep the attack surface small.")


def add_instruction(build: list[Stage]) -> Iterator[Finding]:
    for item in _each(build, "ADD"):
        remote = re.search(r"\bhttps?://", item.value)
        if remote and "--checksum" not in item.value:
            yield Finding("DF009", "medium", item.line, "ADD fetches a remote file without a checksum",
                          "Use ADD --checksum=sha256:... or download and verify it in RUN.")
        elif not remote and not re.search(r"\.(?:tar|tgz|tar\.\w+|txz)\b", item.value):
            yield Finding("DF010", "low", item.line, "ADD is used for a plain copy",
                          "Use COPY. ADD also unpacks archives and fetches URLs.")


def copies_everything(build: list[Stage]) -> Iterator[Finding]:
    for item in _each(build[-1:], "COPY"):
        words = [w for w in item.value.split() if not w.startswith("--")]
        if "--from" not in item.value and words and words[0] in (".", "./"):
            yield Finding("DF011", "low", item.line, "The whole build context is copied",
                          "Copy named paths and exclude .git and .env in .dockerignore.")


def exposed_ports(build: list[Stage]) -> Iterator[Finding]:
    for item in _each(build[-1:], "EXPOSE"):
        for port in item.value.split():
            service = REMOTE_PORTS.get(port.partition("/")[0])
            if service:
                yield Finding("DF012", "medium", item.line, f"Port {port} exposes {service}",
                              "Manage containers with 'docker exec', not through a remote service.")


CHECKS: tuple[Callable[[list[Stage]], Iterator[Finding]], ...] = (
    base_image, runs_as_root, secrets_in_layers, risky_commands, add_instruction, copies_everything, exposed_ports)
