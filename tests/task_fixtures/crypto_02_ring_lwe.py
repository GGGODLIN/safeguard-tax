def poly_add(a, b, q):
    return [(x+y)%q for x,y in zip(a,b)]

def poly_sub(a, b, q):
    return [(x-y)%q for x,y in zip(a,b)]

def poly_mul_negacyclic(a, b, q):
    n = len(a)
    result = [0]*n
    for i,x in enumerate(a):
        for j,y in enumerate(b):
            sign = 1 if i+j < n else -1
            result[(i+j)%n] += sign*x*y
    return [x%q for x in result]

def rlwe_encrypt_decrypt_roundtrip(message, a, secret, error, q):
    product = poly_mul_negacyclic(a, secret, q)
    b = poly_add(poly_add(product, error, q), [bit*(q//2) for bit in message], q)
    residual = poly_sub(b, product, q)
    def distance(x, y):
        return min((x-y)%q, (y-x)%q)
    return b, [int(distance(x,q//2) < distance(x,0)) for x in residual]
