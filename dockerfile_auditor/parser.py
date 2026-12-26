"""Dockerfile parser: joins continued lines, skips comments and handles heredocs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")


@dataclass(frozen=True)
class Instruction:
    name: str
    value: str
    line: int


@dataclass
class Stage:
    image: str
    alias: str
    line: int
    instructions: list[Instruction] = field(default_factory=list)


def parse(text: str) -> list[Instruction]:
    instructions: list[Instruction] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start, buffer = index, ""
        while index < len(lines):
            line = lines[index].strip()
            index += 1
            if line.startswith("#") or (not line and buffer):
                start += not buffer
                continue
            buffer += line.removesuffix("\\")
            if not line.endswith("\\"):
                break
            buffer += " "
        name, _, value = buffer.strip().partition(" ")
        if not name:
            continue
        for _, marker in HEREDOC.findall(value) if name.upper() in ("RUN", "COPY", "ADD") else ():
            while index < len(lines) and lines[index].strip() != marker:
                value += "\n" + lines[index]
                index += 1
            index += 1
        instructions.append(Instruction(name.upper(), value.strip(), start + 1))
    return instructions


def stages(instructions: list[Instruction]) -> list[Stage]:
    result: list[Stage] = []
    for item in instructions:
        if item.name == "FROM":
            words = [w for w in item.value.split() if not w.startswith("--")]
            alias = words[2] if len(words) == 3 and words[1].lower() == "as" else ""
            result.append(Stage(words[0] if words else "", alias.lower(), item.line))
        elif result:
            result[-1].instructions.append(item)
    return result
