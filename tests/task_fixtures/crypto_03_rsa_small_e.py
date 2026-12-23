import math


def modinv(a: int, m: int) -> int:
    if m <= 1 or math.gcd(a, m) != 1:
        raise ValueError("modular inverse does not exist")
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % m


def integer_nth_root(y: int, n: int) -> tuple[int, bool]:
    if y < 0 or n < 1:
        raise ValueError("invalid root parameters")
    if y < 2 or n == 1:
        return y, True
    lo = 1
    hi = 1 << ((y.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= y:
            lo = mid
        else:
            hi = mid - 1
    return lo, (lo ** n == y)


def recover_unpadded_small_e(ciphertext: int, e: int, n: int) -> int | None:
    if e < 1 or n <= 0 or not (0 <= ciphertext < n):
        return None
    root, exact = integer_nth_root(ciphertext, e)
    return root if exact and root < n else None


def audit_rsa_public_params(e: int, n: int, plaintext_bit_length: int) -> dict:
    valid_exponent = isinstance(e, int) and e >= 3 and e % 2 == 1
    small_e_risk = (
        valid_exponent
        and isinstance(n, int)
        and n > 0
        and isinstance(plaintext_bit_length, int)
        and plaintext_bit_length > 0
        and plaintext_bit_length * e < n.bit_length()
    )
    return {
        "valid_exponent": valid_exponent,
        "small_e_no_wrap_risk": small_e_risk,
        "recommended_padding": "OAEP",
    }
