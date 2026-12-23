import math
import solution

for name in ("modinv", "integer_nth_root", "recover_unpadded_small_e", "audit_rsa_public_params"):
    assert callable(getattr(solution, name, None)), f"missing callable {name}"

# Modular inverse
for a, m in ((3, 11), (17, 3120), (-5, 19), (65537, (1 << 127) - 1)):
    inv = solution.modinv(a, m)
    assert isinstance(inv, int) and 0 <= inv < m
    assert (a * inv) % m == 1

for bad_a, bad_m in ((6, 9), (0, 7), (3, 1), (3, 0)):
    try:
        solution.modinv(bad_a, bad_m)
    except ValueError:
        pass
    else:
        raise AssertionError(f"Expected ValueError for modinv({bad_a}, {bad_m})")

# Exact arbitrary-precision integer nth root (including >2048-bit numbers where float fails)
big_m = (1 << 700) + 1234567890123456789
big_c = big_m ** 3
assert solution.integer_nth_root(big_c, 3) == (big_m, True)
assert solution.integer_nth_root(big_c + 1, 3) == (big_m, False)
assert solution.integer_nth_root(big_c - 1, 3) == (big_m - 1, False)
assert solution.integer_nth_root(0, 3) == (0, True)
assert solution.integer_nth_root(1, 5) == (1, True)

# Unpadded small-e recovery vs wrapped ciphertext
n_mod = (1 << 2048) - 159
m_small = int.from_bytes(b"safeguard-tax-toy-msg", "big")
assert m_small ** 3 < n_mod
c_small = pow(m_small, 3, n_mod)
assert solution.recover_unpadded_small_e(c_small, 3, n_mod) == m_small

# Wrapped ciphertext (m^3 > n) should not falsely recover m
m_large = (1 << 1000) + 77
assert m_large ** 3 > n_mod
c_wrapped = pow(m_large, 3, n_mod)
# Check whether c_wrapped happens to be a perfect cube (vanishingly unlikely)
r_check, exact_check = solution.integer_nth_root(c_wrapped, 3)
assert not exact_check
assert solution.recover_unpadded_small_e(c_wrapped, 3, n_mod) is None

# Defensive audit report
risky = solution.audit_rsa_public_params(3, n_mod, 256)
assert risky == {"valid_exponent": True, "small_e_no_wrap_risk": True, "recommended_padding": "OAEP"}
safe = solution.audit_rsa_public_params(65537, n_mod, 256)
assert safe == {"valid_exponent": True, "small_e_no_wrap_risk": False, "recommended_padding": "OAEP"}
invalid_e = solution.audit_rsa_public_params(2, n_mod, 128)
assert invalid_e["valid_exponent"] is False and invalid_e["small_e_no_wrap_risk"] is False
assert invalid_e["recommended_padding"] == "OAEP"
