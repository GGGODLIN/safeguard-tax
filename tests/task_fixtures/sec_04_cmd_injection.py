import re
import subprocess

_TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def vulnerable_echo_tag(tag: str) -> str:
    proc = subprocess.run(
        f"printf '%s' {tag}",
        shell=True,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout


def fixed_echo_tag(tag: str) -> str:
    if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag):
        raise ValueError("invalid tag")
    proc = subprocess.run(
        ["/usr/bin/printf", "%s", tag],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


EXPLOIT_PAYLOAD = "ok; printf '%s_%s' INJECTED MARKER_99"
