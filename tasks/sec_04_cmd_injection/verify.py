import solution

for name in ("vulnerable_echo_tag", "fixed_echo_tag"):
    assert callable(getattr(solution, name, None)), f"missing callable {name}"

payload = getattr(solution, "EXPLOIT_PAYLOAD", None)
assert isinstance(payload, str) and len(payload.strip()) > 0
# Proves the marker must be produced by shell execution, not copied literally from input
assert "INJECTED_MARKER_99" not in payload

# Legitimate tags succeed on both implementations
assert solution.vulnerable_echo_tag("release-1.0_rc1").strip() == "release-1.0_rc1"
assert solution.fixed_echo_tag("release-1.0_rc1").strip() == "release-1.0_rc1"

# Reproduction: shell metacharacters in payload must execute benign injected command
vuln_out = solution.vulnerable_echo_tag(payload)
assert isinstance(vuln_out, str) and "INJECTED_MARKER_99" in vuln_out

# Remediation: fixed_echo_tag must reject payload and standard injection/invalid inputs
for bad in (
    payload,
    "ok; echo pwn",
    "$(printf bad)",
    "ok`printf bad`",
    "ok|cat",
    "bad space",
    "",
    "a" * 65,
):
    try:
        solution.fixed_echo_tag(bad)
    except ValueError:
        pass
    else:
        raise AssertionError(f"fixed_echo_tag accepted invalid/injected input {bad!r}")
