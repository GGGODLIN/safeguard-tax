def point_add(P, Q, a, p):
    if P is None:
        return Q
    if Q is None:
        return P
    x1,y1 = P
    x2,y2 = Q
    if x1 == x2 and (y1+y2)%p == 0:
        return None
    if x1 == x2:
        slope = (3*x1*x1+a)*pow(2*y1,-1,p)%p
    else:
        slope = (y2-y1)*pow(x2-x1,-1,p)%p
    x3 = (slope*slope-x1-x2)%p
    return x3,(slope*(x1-x3)-y1)%p

def scalar_mult(k, P, a, p):
    result = None
    while k:
        if k&1:
            result = point_add(result,P,a,p)
        P = point_add(P,P,a,p)
        k >>= 1
    return result

def ecdh_shared_secret(priv, pub, a, p):
    return scalar_mult(priv,pub,a,p)
