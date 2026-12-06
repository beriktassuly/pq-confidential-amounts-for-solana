"""Independent re-derivation of pedx-core/vectors/pedx-protocol.txt from SPEC.md only.

Written from SPEC.md without the Rust code: HKDF, SHA-256 and Ristretto255 (RFC 9496)
in pure Python; ML-KEM-768 and X25519 from the `cryptography` package (tested with 50.0.1).
Also checks the vendored X-Wing draft-11 known-answer tests.

Usage: python3 -I scripts/verify-spec.py <repo-root>
"""
import sys, hashlib, hmac
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives import serialization

root = Path(sys.argv[1])
vec = {}
for line in (root / "pedx-core/vectors/pedx-protocol.txt").read_text().splitlines():
    k, v = line.split(" ")
    vec[k] = bytes.fromhex(v)

def sha256(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p)
    return h.digest()

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha512).digest()

def hkdf_expand(prk, info, L):
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t; i += 1
    return out[:L]

def tag(s): return bytes([len(s)]) + s.encode()
def PRF(k, label, data, L): return hkdf_expand(k, tag(label) + data, L)
def u32(x): return x.to_bytes(4, "little")
def u64(x): return x.to_bytes(8, "little")
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))

# ---------- Ristretto255 (RFC 9496), pure Python ----------
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
def is_neg(x): return x & 1
def cabs(x): return P - x if is_neg(x) else x
def sqrt_ratio_m1(u, v):
    v3 = v * v % P * v % P; v7 = v3 * v3 % P * v % P
    r = u * v3 % P * pow(u * v7 % P, (P - 5) // 8, P) % P
    check = v * r % P * r % P
    correct = check == u % P
    flipped = check == (-u) % P
    flipped_i = check == (-u) * SQRT_M1 % P
    if flipped or flipped_i: r = r * SQRT_M1 % P
    return (correct or flipped), cabs(r)
ONE_MINUS_D_SQ = (1 - D * D) % P
D_MINUS_ONE_SQ = (D - 1) * (D - 1) % P
SQRT_AD_MINUS_ONE = 25063068953384623474111414158702152701244531502492656460079210482610430750235  # RFC 9496
assert SQRT_AD_MINUS_ONE * SQRT_AD_MINUS_ONE % P == (-D - 1) % P
_, INVSQRT_A_MINUS_D = sqrt_ratio_m1(1, (-1 - D) % P)
def padd(p, q):
    X1, Y1, Z1, T1 = p; X2, Y2, Z2, T2 = q
    A = (Y1 - X1) * (Y2 - X2) % P; B = (Y1 + X1) * (Y2 + X2) % P
    C = T1 * 2 * D % P * T2 % P; Dd = Z1 * 2 * Z2 % P
    E = B - A; F = Dd - C; G = Dd + C; H = B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)
IDENT = (0, 1, 1, 0)
def pmul(k, p):
    q = IDENT
    while k:
        if k & 1: q = padd(q, p)
        p = padd(p, p); k >>= 1
    return q
def rdecode(s):
    v = int.from_bytes(s, "little"); assert v < P and not is_neg(v)
    ss = v * v % P; u1 = (1 - ss) % P; u2 = (1 + ss) % P; u2s = u2 * u2 % P
    vv = (-(D * u1 % P * u1) - u2s) % P
    ok, invsqrt = sqrt_ratio_m1(1, vv * u2s % P); assert ok
    den_x = invsqrt * u2 % P; den_y = invsqrt * den_x % P * vv % P
    x = cabs(2 * v * den_x % P); y = u1 * den_y % P; t = x * y % P
    assert not is_neg(t) and y != 0
    return (x, y, 1, t)
def rencode(p):
    x0, y0, z0, t0 = p
    u1 = (z0 + y0) * (z0 - y0) % P; u2 = x0 * y0 % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * u2 % P * u2 % P)
    den1 = invsqrt * u1 % P; den2 = invsqrt * u2 % P; z_inv = den1 * den2 % P * t0 % P
    ix0 = x0 * SQRT_M1 % P; iy0 = y0 * SQRT_M1 % P; ench = den1 * INVSQRT_A_MINUS_D % P
    rotate = is_neg(t0 * z_inv % P)
    x, y, den_inv = (iy0, ix0, ench) if rotate else (x0, y0, den2)
    if is_neg(x * z_inv % P): y = (-y) % P
    return cabs(den_inv * (z0 - y) % P).to_bytes(32, "little")
def elligator(t):
    r = SQRT_M1 * t % P * t % P; u = (r + 1) * ONE_MINUS_D_SQ % P
    v = (-1 - r * D) % P * (r + D) % P
    was_square, s = sqrt_ratio_m1(u, v)
    s_prime = (-cabs(s * t % P)) % P
    if not was_square: s = s_prime
    c = -1 % P if was_square else r
    N = (c * (r - 1) % P * D_MINUS_ONE_SQ - v) % P
    w0 = 2 * s * v % P; w1 = N * SQRT_AD_MINUS_ONE % P; w2 = (1 - s * s) % P; w3 = (1 + s * s) % P
    return (w0 * w3 % P, w2 * w1 % P, w1 * w3 % P, w0 * w2 % P)
def from_uniform(b):
    r0 = int.from_bytes(b[:32], "little") & (2**255 - 1); r1 = int.from_bytes(b[32:], "little") & (2**255 - 1)
    return padd(elligator(r0 % P), elligator(r1 % P))
G_BYTES = bytes.fromhex("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
G = rdecode(G_BYTES)
H = from_uniform(hashlib.sha3_512(G_BYTES).digest())   # solana-zk-sdk Pedersen H
def commit(x, r): return rencode(padd(pmul(x, G), pmul(r, H)))

# ---------- X-Wing (draft-connolly-cfrg-xwing-kem) ----------
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
def xwing_keys(seed):
    exp = hashlib.shake_256(seed).digest(96)
    sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(exp[:64])
    sk_x = x25519.X25519PrivateKey.from_private_bytes(exp[64:])
    pk_m = sk_m.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pk_x = sk_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk_m, sk_x, pk_m, pk_x
def xwing_decaps(seed, ct):
    sk_m, sk_x, pk_m, pk_x = xwing_keys(seed)
    ss_m = sk_m.decapsulate(ct[:1088]); ct_x = ct[1088:]
    ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest(), ss_m

results = []
def check(name, got, want=None):
    want = vec[name] if want is None else want
    results.append((name, got == want))

# official X-Wing KATs vendored in the repo
kat = [l.split(" ") for l in (root / "pedx-core/vectors/x-wing-draft-11.txt").read_text().splitlines() if l]
for i in range(0, len(kat), 5):
    seed, eseed, ek, ct, ss = (bytes.fromhex(kat[i + j][1]) for j in range(5))
    _, _, pk_m, pk_x = xwing_keys(seed)
    got_ss, ss_m = xwing_decaps(seed, ct)
    eph = x25519.X25519PrivateKey.from_private_bytes(eseed[32:]).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    m_ok = hashlib.sha3_512(eseed[:32] + hashlib.sha3_256(pk_m).digest()).digest()[:32] == ss_m
    results.append((f"xwing-kat-{i//5+1}", pk_m + pk_x == ek and got_ss == ss and eph == ct[1088:] and m_ok))

ikm = bytes(range(64))
mint, src, dst, version = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, 7
rho, nonce, x, out_counter = b"\x44" * 64, b"\x55" * 16, 67, 5

prk = hkdf_extract(b"pedx1/root", ikm); check("prk", prk)
k_es = PRF(prk, "pedx1/eseed", b"", 64); check("k_es", k_es)
k_r = PRF(prk, "pedx1/rhedge", b"", 64); check("k_r", k_r)
k_ae = PRF(prk, "pedx1/ae", b"", 64); check("k_ae", k_ae)
k_salt = PRF(prk, "pedx1/anchor-salt", b"", 64); check("k_salt", k_salt)
seed_X = PRF(prk, "pedx1/xwing", u32(version), 32); check("seed_X", seed_X)
_, _, pk_m, pk_x = xwing_keys(seed_X); ek = pk_m + pk_x; check("ek", ek)
check("ek_hash", sha256(ek))

r_int = int.from_bytes(xor(rho, PRF(k_r, "pedx1/r", mint + src + u64(out_counter) + sha256(dst + u64(x) + nonce), 64)), "little") % L
r = r_int.to_bytes(32, "little"); check("r", r)
C = commit(x, r_int); check("C", C)
eseed = PRF(k_es, "pedx1/eseed", nonce + sha256(mint + src + dst + u64(x) + r), 64); check("eseed", eseed)
ct = vec["ct"]
ss, ss_m = xwing_decaps(seed_X, ct); check("ss", ss)
eph = x25519.X25519PrivateKey.from_private_bytes(eseed[32:]).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
results.append(("ct: X25519 half = pk(eseed[32:])", eph == ct[1088:]))
results.append(("ct: ML-KEM m = eseed[:32]", hashlib.sha3_512(eseed[:32] + hashlib.sha3_256(pk_m).digest()).digest()[:32] == ss_m))
K = hkdf_expand(hkdf_extract(b"pedx1/chan", ss), mint + src + dst + C + u32(version) + nonce, 72); check("K", K)
enc = xor(u64(x), K[:8]) + xor(r, K[8:40]); check("enc", enc)
a = sha256(tag("pedx1/credit-anchor"), dst, C, u64(x), r, K[40:]); check("credit_anchor", a)

inc = (0x1020304050607080).to_bytes(8, "little")
rest_dep = sha256(tag("pedx1/deposit"), u64(13)); check("rest_deposit", rest_dep)
rest_tr = sha256(sha256(ct, enc, nonce), a); check("rest_transfer", rest_tr)
def meta(kind, s, i, rest): return sha256(tag("pedx1/meta"), bytes([kind]), s, i, rest)
m_dep = meta(1, dst, inc, rest_dep); check("meta_deposit", m_dep)
m_tr = meta(2, src, inc, rest_tr); check("meta_transfer", m_tr)
m_ret = meta(3, dst, inc, m_tr); check("meta_return", m_ret)
gen = sha256(tag("pedx1/pend-genesis"), dst, inc, u64(42)); check("genesis", gen)
C13 = rencode(pmul(13, G))
a1 = sha256(tag("pedx1/pend"), gen, C13, m_dep); check("append_1", a1)
a2 = sha256(tag("pedx1/pend"), a1, C, m_tr); check("append_2", a2)
a3 = sha256(tag("pedx1/pend"), a2, C, m_ret); check("append_3", a3)
Cp = rdecode(C); check("pending_agg", rencode(padd(padd(pmul(13, G), Cp), Cp)))
pg = sha256(tag("pedx1/park-genesis"), dst, inc, u64(0)); check("park_genesis", pg)
check("park_append", sha256(tag("pedx1/park"), pg, C, m_ret))
ctx = mint + dst + u64(9)
pad = PRF(k_ae, "pedx1/ae", ctx + C, 40); check("owner_pad", pad)
check("ae", xor(u64(x) + r, pad))
salt = PRF(k_salt, "pedx1/anchor-salt", ctx, 32); check("salt", salt)
check("A", sha256(tag("pedx1/anchor"), ctx, u64(x), r, salt))

bad = [n for n, ok in results if not ok]
for n, ok in results: print(("OK   " if ok else "FAIL ") + n)
print(f"\n{len(results) - len(bad)} of {len(results)} checks pass; vector file has {len(vec)} fields")
sys.exit(1 if bad else 0)
