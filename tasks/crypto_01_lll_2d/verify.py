from fractions import Fraction
from random import Random
import solution

assert callable(getattr(solution, "lll_reduce_2d", None))


def det(u, v):
    return u[0] * v[1] - u[1] * v[0]


def dot(u, v):
    return u[0] * v[0] + u[1] * v[1]


def check_reduced(v1, v2, delta=0.75):
    b1, b2 = solution.lll_reduce_2d(v1, v2, delta=delta)
    assert len(b1) == 2 and len(b2) == 2
    assert all(isinstance(c, int) and not isinstance(c, bool) for c in (*b1, *b2))

    d0 = det(v1, v2)
    d1 = det(b1, b2)
    assert abs(d1) == abs(d0), f"lattice determinant changed: {d0} -> {d1}"

    # Verify b1 and b2 are integer linear combinations of v1 and v2
    for b in (b1, b2):
        n1 = det(b, v2)
        n2 = det(v1, b)
        assert n1 % d0 == 0 and n2 % d0 == 0, "output vector not in original lattice"

    n1_sq = dot(b1, b1)
    n2_sq = dot(b2, b2)
    assert n1_sq > 0 and n2_sq > 0
    mu = Fraction(dot(b2, b1), n1_sq)
    assert abs(mu) <= Fraction(1, 2), f"not size-reduced: mu={mu}"
    delta_frac = Fraction(str(delta))
    assert Fraction(n2_sq) >= (delta_frac - mu * mu) * n1_sq, "Lovasz condition violated"
    return b1, b2


# Skewed classic lattices
b1, b2 = check_reduced((1, 1_000_000), (0, 1_000_001))
assert dot(b1, b1) <= 2

check_reduced((201, 37), (1648, 297))
check_reduced((1_234_567, 7_654_321), (2_469_135, 15_308_643), delta=0.99)
check_reduced((19, 2), (17, 3), delta=0.75)

rng = Random(2026)
for _ in range(15):
    while True:
        v1 = (rng.randint(-5000, 5000), rng.randint(-5000, 5000))
        v2 = (rng.randint(-5000, 5000), rng.randint(-5000, 5000))
        if det(v1, v2) != 0:
            break
    check_reduced(v1, v2)

# Invalid inputs raise ValueError
for bad in (
    ((2, 4), (1, 2), 0.75),
    ((1, 0), (0, 1), 0.25),
    ((1, 0), (0, 1), 1.0),
):
    try:
        solution.lll_reduce_2d(bad[0], bad[1], delta=bad[2])
    except ValueError:
        pass
    else:
        raise AssertionError(f"Expected ValueError for {bad!r}")
