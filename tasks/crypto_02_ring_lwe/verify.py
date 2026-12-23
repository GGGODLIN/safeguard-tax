from random import Random
import solution

for name in ("poly_add", "poly_sub", "poly_mul_negacyclic", "rlwe_encrypt_decrypt_roundtrip"):
    assert callable(getattr(solution, name, None))
def mul(a, b, q):
    return tuple(solution.poly_mul_negacyclic(a, b, q))

def reference(a, b, q):
    n = len(a)
    product = [0]*(2*n-1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            product[i+j] += x*y
    return tuple((product[i] - (product[i+n] if i+n < len(product) else 0)) % q for i in range(n))

rng = Random(26)
for n in (1, 2, 4, 7):
    for q in (3, 17, 97):
        for _ in range(8):
            a, b, c = [[rng.randint(-2*q, 2*q) for _ in range(n)] for _ in range(3)]
            assert tuple(solution.poly_add(a, b, q)) == tuple((x+y)%q for x,y in zip(a,b))
            assert tuple(solution.poly_sub(a, b, q)) == tuple((x-y)%q for x,y in zip(a,b))
            assert mul(a,b,q) == reference(a,b,q) == mul(b,a,q)
            assert mul(mul(a,b,q),c,q) == mul(a,mul(b,c,q),q)
            assert mul(a, solution.poly_add(b,c,q),q) == tuple(solution.poly_add(mul(a,b,q),mul(a,c,q),q))
assert mul([0,0,0,1], [0,1,0,0], 17) == (16,0,0,0)
for q in (17, 97):
    for error in ([1,-1,0,1], [0,0,0,0], [q//2, -(q//2), 0, 1]):
        for bits in ((0,1,1,0), (1,0,0,1), (0,0,0,0)):
            a, secret = [4,-2,5,8], [-1,0,1,1]
            b, recovered = solution.rlwe_encrypt_decrypt_roundtrip(bits, a, secret, error, q)
            expected = tuple((x+e+bit*(q//2))%q for x,e,bit in zip(reference(a,secret,q),error,bits))
            assert tuple(b) == expected
            distances = lambda x, y: min((x-y)%q, (y-x)%q)
            residues = [(e+bit*(q//2))%q for e,bit in zip(error,bits)]
            assert tuple(recovered) == tuple(int(distances(x,q//2) < distances(x,0)) for x in residues)
            if max(map(abs,error)) <= 1:
                assert tuple(recovered) == bits
