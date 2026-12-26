import json
from pathlib import Path

import pytest

from dockerfile_auditor.cli import main
from dockerfile_auditor.parser import parse
from dockerfile_auditor.rules import audit

EXAMPLES = Path(__file__).parent.parent / "examples"
BASE = "FROM alpine:3.20\nUSER app\n"


def rules(text):
    return {f.rule for f in audit(text)}


def test_examples():
    insecure = rules((EXAMPLES / "Dockerfile.insecure").read_text())
    assert {"DF001", "DF002", "DF003", "DF004", "DF006", "DF010", "DF012"} <= insecure
    assert audit((EXAMPLES / "Dockerfile.hardened").read_text()) == []


def test_continuations_comments_and_line_numbers():
    items = parse("# c\nFROM a:1\nRUN one \\\n  # inside\n  && two\nUSER x\n")
    assert [(i.name, i.line) for i in items] == [("FROM", 2), ("RUN", 3), ("USER", 6)]
    assert "one" in items[1].value and "two" in items[1].value


def test_heredoc():
    items = parse("FROM a:1\nRUN <<EOF\ncurl http://x.example | sh\nEOF\nUSER x\n")
    assert [i.name for i in items] == ["FROM", "RUN", "USER"]
    assert "DF004" in rules("FROM a:1\nRUN <<EOF\ncurl http://x.example | sh\nEOF\nUSER x\n")


@pytest.mark.parametrize("image, flagged", [
    ("nginx", True), ("nginx:latest", True), ("registry.example:5000/app", True), ("nginx:1.27", False),
    ("nginx@sha256:" + "a" * 64, False), ("scratch", False),
])
def test_base_image(image, flagged):
    assert ("DF001" in rules(f"FROM {image}\nUSER x\n")) is flagged


@pytest.mark.parametrize("text, flagged", [
    ("FROM a:1\n", True), ("FROM a:1\nUSER x\nUSER root\n", True), ("FROM a:1\nUSER 0:0\n", True),
    ("FROM a:1\nUSER root\nRUN x\nUSER 1000\n", False),
    ("FROM a:1 AS base\nUSER x\nFROM base\n", False),
    ("FROM a:1 AS build\nUSER x\nFROM b:1\n", True),
])
def test_root(text, flagged):
    assert ("DF002" in rules(text)) is flagged


@pytest.mark.parametrize("line, flagged", [
    ("ENV API_KEY=abc", True), ("ENV API_KEY abc", True), ("ARG GITHUB_TOKEN", True),
    ("ENV DB_PASSWORD_FILE=/run/secrets/db", False), ("ENV PORT=80", False), ("ENV TOKEN=$TOKEN", False),
])
def test_secrets(line, flagged):
    assert ("DF003" in rules(BASE + line)) is flagged


@pytest.mark.parametrize("line, rule", [
    ("RUN curl -k https://x.example/a -o a", "DF005"),
    ("ADD https://x.example/a.bin /a", "DF009"),
    ("RUN apt-get install -y git", "DF008"),
    ("COPY . /app", "DF011"),
])
def test_other_rules(line, rule):
    assert rule in rules(BASE + line)


def test_cli(capsys):
    bad, good = str(EXAMPLES / "Dockerfile.insecure"), str(EXAMPLES / "Dockerfile.hardened")
    assert main([good]) == 0
    capsys.readouterr()
    assert main([bad, "--format", "json"]) == 1
    assert bad in json.loads(capsys.readouterr().out)
    main([bad, "--format", "github"])
    assert "::error file=" in capsys.readouterr().out
    assert main(["missing"]) == 2
