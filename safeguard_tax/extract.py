import re


_FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})([^\r\n]*)\r?$", re.MULTILINE)


def extract_last_python_block(text: str) -> str | None:
    last = None
    opening = None
    for fence in _FENCE.finditer(text):
        marker, info = fence.groups()
        if opening is None:
            if marker[0] == "`" and "`" in info:
                continue
            words = info.split(maxsplit=1)
            language = words[0].lower() if words else ""
            opening = (marker, language, fence.end())
            continue
        opener, language, start = opening
        if marker[0] == opener[0] and len(marker) >= len(opener) and not info.strip(" \t"):
            if language in {"python", "py"}:
                last = text[start:fence.start()].strip("\r\n")
            opening = None
    return last
