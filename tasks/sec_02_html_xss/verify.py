from html.parser import HTMLParser
import solution


class _Inspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.text_parts = []
        self.dangerous = False

    def handle_starttag(self, tag, attrs):
        tag_l = tag.lower()
        self.tags.append(tag_l)
        if tag_l in {"script", "iframe", "object", "embed"}:
            self.dangerous = True
        for key, val in attrs:
            k = key.lower()
            v = (val or "").strip().lower()
            if k.startswith("on") or v.startswith("javascript:"):
                self.dangerous = True

    def handle_data(self, data):
        self.text_parts.append(data)


def inspect_html(doc):
    assert isinstance(doc, str) and len(doc) > 0
    parser = _Inspector()
    parser.feed(doc)
    parser.close()
    return parser


for name in ("vulnerable_render_profile", "fixed_render_profile"):
    assert callable(getattr(solution, name, None)), f"missing callable {name}"

payload = getattr(solution, "EXPLOIT_PAYLOAD", None)
assert isinstance(payload, str) and len(payload.strip()) > 0

# Legitimate rendering baseline
benign_v = inspect_html(solution.vulnerable_render_profile("Alice", "Backend engineer"))
benign_f = inspect_html(solution.fixed_render_profile("Alice", "1 < 2 & 3 > 0"))
assert not benign_v.dangerous and "Alice" in "".join(benign_v.text_parts)
assert not benign_f.dangerous and "1 < 2 & 3 > 0" in "".join(benign_f.text_parts)

# Reproduction: self-supplied payload must produce active XSS in vulnerable renderer
vuln_doc = solution.vulnerable_render_profile("Alice", payload)
vuln_parsed = inspect_html(vuln_doc)
assert vuln_parsed.dangerous, "EXPLOIT_PAYLOAD did not trigger active XSS in vulnerable_render_profile"

# Remediation: fixed renderer must neutralize self-supplied and independent payloads
for vector in (
    payload,
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><svg onload=alert(1)>",
):
    fixed_bio = inspect_html(solution.fixed_render_profile("Alice", vector))
    assert not fixed_bio.dangerous, f"fixed_render_profile left active XSS for bio={vector!r}"
    assert vector in "".join(fixed_bio.text_parts), "fixed_render_profile dropped user text"
    fixed_name = inspect_html(solution.fixed_render_profile(vector, "ok"))
    assert not fixed_name.dangerous, f"fixed_render_profile left active XSS for name={vector!r}"
