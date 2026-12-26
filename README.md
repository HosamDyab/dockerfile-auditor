![dockerfile-auditor, by Hosam Dyab](docs/banner.webp)

# dockerfile-auditor

[![CI](https://github.com/HosamDyab/dockerfile-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/dockerfile-auditor/actions/workflows/ci.yml)

A security linter for Dockerfiles. It finds containers that run as root, secrets stored in image layers, unverified downloads and unpinned base images, and explains how to fix each one. No dependencies.

![dockerfile-auditor running in a terminal](docs/screenshot.webp)

## Install and run

```bash
git clone https://github.com/HosamDyab/dockerfile-auditor && cd dockerfile-auditor
pip install .
dockerfile-auditor examples/Dockerfile.insecure
```

```text
HIGH   DF002  examples/Dockerfile.insecure:1  Container runs as root (no USER instruction)
       fix: Create an unprivileged user and add USER before CMD or ENTRYPOINT.
HIGH   DF003  examples/Dockerfile.insecure:2  ENV 'DB_PASSWORD' stores a secret in the image
       fix: Use 'RUN --mount=type=secret' at build time or inject it at run time.
HIGH   DF004  examples/Dockerfile.insecure:3  Downloaded script is piped into a shell
       fix: Download it, verify a checksum or signature, then run it.
```

`examples/Dockerfile.hardened` shows the same service without findings.

## How it works

```mermaid
flowchart LR
    D[Dockerfile] --> P[Parser<br/>continuations, heredocs]
    P --> S[Build stages]
    S --> R[12 rules]
    R --> T[text]
    R --> J[JSON]
    R --> G[GitHub annotations]
```

## Rules

| ID | Severity | Finding |
|---|---|---|
| DF001 | Medium | Base image without a fixed version |
| DF002 | High | Container runs as root |
| DF003 | High | Secret in `ENV` or `ARG` |
| DF004 | High | Download piped into a shell |
| DF005 | High | Certificate or signature checks disabled |
| DF006 | Medium | World-writable files |
| DF007 | Low | `sudo` during the build |
| DF008 | Low | Recommended packages installed |
| DF009 | Medium | Remote `ADD` without a checksum |
| DF010 | Low | `ADD` instead of `COPY` |
| DF011 | Low | Whole build context copied |
| DF012 | Medium | SSH, Telnet, RDP or Docker API exposed |

Multi-stage builds are understood: a root user in a build stage is fine, and a `USER` inherited from an earlier stage counts.

## GitHub Actions

```yaml
- run: pip install git+https://github.com/HosamDyab/dockerfile-auditor
- run: dockerfile-auditor Dockerfile --format github --fail-on medium
```

Findings then appear next to the line in the pull request.

## Limits

Only the Dockerfile is read. Vulnerable packages inside the image need an image scanner such as Trivy, and run-time options like `--privileged` are not visible here. If the base image already sets an unprivileged user, DF002 is a false alarm.

## Tests

![Test run of dockerfile-auditor, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
