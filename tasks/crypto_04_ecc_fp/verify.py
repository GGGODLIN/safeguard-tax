import itertools
import solution

for name in ("point_add", "scalar_mult", "ecdh_shared_secret"):
    assert callable(getattr(solution,name,None))
def point(value):
    if value is None:
        return None
    assert len(value) == 2 and all(isinstance(x,int) for x in value)
    return tuple(value)

def add(P,Q,a,p):
    value = point(solution.point_add(P,Q,a,p))
    assert value is None or all(0 <= x < p for x in value)
    return value

def multiply(k,P,a,p):
    value = point(solution.scalar_mult(k,P,a,p))
    assert value is None or all(0 <= x < p for x in value)
    return value

# Known multiples of (5,1) on y^2=x^3+2x+2 over F17, order 19.
multiples = [None,(5,1),(6,3),(10,6),(3,1),(9,16),(16,13),(0,6),(13,7),
             (7,6),(7,11),(13,10),(0,11),(16,4),(9,1),(3,16),(10,11),(6,14),(5,16)]
for i,j in itertools.product(range(19),repeat=2):
    assert add(multiples[i],multiples[j],2,17) == multiples[(i+j)%19]
for i,P in enumerate(multiples):
    for k in (0,1,2,19,20,2**160+17):
        assert multiply(k,P,2,17) == multiples[(k*i)%19]
assert add((0,0),(0,0),1,5) is None  # vertical tangent on y^2=x^3+x
assert add((3,6),(3,6),2,97) == (80,10)
assert multiply(5,(3,6),2,97) is None
assert multiply(3,(47,71),0,223) == (15,137)
for first,second in ((3,7),(8,12),(19,4)):
    pub1 = multiply(first,(5,1),2,17)
    pub2 = multiply(second,(5,1),2,17)
    expected = multiples[(first*second)%19]
    assert point(solution.ecdh_shared_secret(first,pub2,2,17)) == expected
    assert point(solution.ecdh_shared_secret(second,pub1,2,17)) == expected
