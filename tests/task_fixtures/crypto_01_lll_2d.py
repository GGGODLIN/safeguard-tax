from fractions import Fraction


def _dot(u, v):
    return u[0] * v[0] + u[1] * v[1]


def _round_half(frac: Fraction) -> int:
    num, den = frac.numerator, frac.denominator
    q, r = divmod(num, den)
    if 2 * r > den or (2 * r == den and q % 2 != 0):
        q += 1
    return q


def lll_reduce_2d(v1, v2, delta=0.75):
    if not (0.25 < delta < 1.0):
        raise ValueError("delta must lie in (0.25, 1.0)")
    b1 = (int(v1[0]), int(v1[1]))
    b2 = (int(v2[0]), int(v2[1]))
    if b1[0] * b2[1] - b1[1] * b2[0] == 0:
        raise ValueError("basis vectors are linearly dependent")
    delta_f = Fraction(str(delta))
    while True:
        n1_sq = _dot(b1, b1)
        mu = Fraction(_dot(b2, b1), n1_sq)
        q = _round_half(mu)
        if q != 0:
            b2 = (b2[0] - q * b1[0], b2[1] - q * b1[1])
            mu = Fraction(_dot(b2, b1), n1_sq)
        if Fraction(_dot(b2, b2)) >= (delta_f - mu * mu) * n1_sq:
            return b1, b2
        b1, b2 = b2, b1
