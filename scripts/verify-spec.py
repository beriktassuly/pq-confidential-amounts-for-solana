"""Independent re-derivation of pedx-core/vectors/pedx-protocol.txt from the protocol formulas.

This implements HKDF, SHA-256, Ristretto255 (RFC 9496) and derandomized ML-KEM-768
encapsulation (FIPS 203, Algorithms 14 and 17) in Python. X25519 and ML-KEM-768
decapsulation use the `cryptography` package (tested with 50.0.1).
Also checks the vendored X-Wing draft-11 known-answer tests.

Usage: python3 -I scripts/verify-spec.py <repo-root>           compare with the vector file
       python3 -I scripts/verify-spec.py <repo-root> --write   write the vector file
"""
import sys, hashlib, hmac
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives import serialization

root = Path(sys.argv[1])
write = sys.argv[2:] == ["--write"]
assert write or not sys.argv[2:], "usage: verify-spec.py <repo-root> [--write]"
vector_path = root / "pedx-core/vectors/pedx-protocol.txt"
vec = {}
if not write:
    for line in vector_path.read_text().splitlines():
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

# ---------- ML-KEM-768 derandomized encapsulation (FIPS 203) ----------
Q = 3329
def brv7(i): return int(f"{i:07b}"[::-1], 2)
ZETA = [pow(17, brv7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * brv7(i) + 1, Q) for i in range(128)]
def bits(b): return [(x >> i) & 1 for x in b for i in range(8)]
def unbits(v): return bytes(sum(v[8 * i + j] << j for j in range(8)) for i in range(len(v) // 8))
def byte_decode(b, d):
    v = bits(b)
    return [sum(v[i * d + j] << j for j in range(d)) for i in range(256)]
def byte_encode(f, d): return unbits([(c >> j) & 1 for c in f for j in range(d)])
def compress(v, d): return (((v << d) + Q // 2) // Q) % (1 << d)
def decompress(v, d): return (v * Q + (1 << (d - 1))) >> d
def ntt(f):
    f = list(f); i = 1; n = 128
    while n >= 2:
        for start in range(0, 256, 2 * n):
            z = ZETA[i]; i += 1
            for j in range(start, start + n):
                t = z * f[j + n] % Q
                f[j + n] = (f[j] - t) % Q; f[j] = (f[j] + t) % Q
        n //= 2
    return f
def ntt_inv(f):
    f = list(f); i = 127; n = 2
    while n <= 128:
        for start in range(0, 256, 2 * n):
            z = ZETA[i]; i -= 1
            for j in range(start, start + n):
                t = f[j]
                f[j] = (t + f[j + n]) % Q; f[j + n] = z * (f[j + n] - t) % Q
        n *= 2
    return [c * 3303 % Q for c in f]
def ntt_mul(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMA[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h
def poly_add(f, g): return [(a + b) % Q for a, b in zip(f, g)]
def sample_ntt(seed):
    stream = hashlib.shake_128(seed).digest(840); out = []; i = 0
    while len(out) < 256:
        d1 = stream[i] + 256 * (stream[i + 1] % 16); d2 = stream[i + 1] // 16 + 16 * stream[i + 2]; i += 3
        if d1 < Q: out.append(d1)
        if d2 < Q and len(out) < 256: out.append(d2)
    return out
def sample_cbd2(seed, n):
    v = bits(hashlib.shake_256(seed + bytes([n])).digest(128))
    return [(v[4 * i] + v[4 * i + 1] - v[4 * i + 2] - v[4 * i + 3]) % Q for i in range(256)]
def mlkem768_encaps_derand(pk, m):
    t = [byte_decode(pk[384 * i:384 * (i + 1)], 12) for i in range(3)]
    assert len(pk) == 1184 and all(c < Q for f in t for c in f)
    rho = pk[1152:]
    g = hashlib.sha3_512(m + hashlib.sha3_256(pk).digest()).digest(); key, coins = g[:32], g[32:]
    A = [[sample_ntt(rho + bytes([j, i])) for j in range(3)] for i in range(3)]
    y = [ntt(sample_cbd2(coins, n)) for n in range(3)]
    e1 = [sample_cbd2(coins, 3 + n) for n in range(3)]
    e2 = sample_cbd2(coins, 6)
    u = []
    for i in range(3):
        acc = [0] * 256
        for j in range(3): acc = poly_add(acc, ntt_mul(A[j][i], y[j]))
        u.append(poly_add(ntt_inv(acc), e1[i]))
    acc = [0] * 256
    for j in range(3): acc = poly_add(acc, ntt_mul(t[j], y[j]))
    v = poly_add(poly_add(ntt_inv(acc), e2), [decompress(b, 1) for b in bits(m)])
    c = b"".join(byte_encode([compress(x, 10) for x in f], 10) for f in u)
    return key, c + byte_encode([compress(x, 4) for x in v], 4)

# ---------- X-Wing (draft-connolly-cfrg-xwing-kem) ----------
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
def xwing_keys(seed):
    exp = hashlib.shake_256(seed).digest(96)
    sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(exp[:64])
    sk_x = x25519.X25519PrivateKey.from_private_bytes(exp[64:])
    return sk_m, sk_x, sk_m.public_key().public_bytes(**RAW), sk_x.public_key().public_bytes(**RAW)
def xwing_encaps_derand(pk, eseed):
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = x25519.X25519PrivateKey.from_private_bytes(eseed[32:])
    ct_x = ek_x.public_key().public_bytes(**RAW)
    ss_x = ek_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    ss_m, ct_m = mlkem768_encaps_derand(pk_m, eseed[:32])
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest(), ct_m + ct_x
def xwing_decaps(seed, ct):
    sk_m, sk_x, pk_m, pk_x = xwing_keys(seed)
    ss_m = sk_m.decapsulate(ct[:1088]); ct_x = ct[1088:]
    ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()

results = []
derived = []
def check(name, got):
    derived.append((name, got))
    if not write: results.append((name, got == vec[name]))

# official X-Wing KATs vendored in the repo: key generation, EncapsulateDerand, Decapsulate
kat = [l.split(" ") for l in (root / "pedx-core/vectors/x-wing-draft-11.txt").read_text().splitlines() if l]
if len(kat) != 15:
    raise ValueError("expected three X-Wing known-answer vectors")
for i in range(0, len(kat), 5):
    seed, eseed, ek, ct, ss = (bytes.fromhex(kat[i + j][1]) for j in range(5))
    _, _, pk_m, pk_x = xwing_keys(seed)
    results.append((f"xwing-kat-{i//5+1}", pk_m + pk_x == ek and xwing_encaps_derand(ek, eseed) == (ss, ct) and xwing_decaps(seed, ct) == ss))

ikm = bytes(range(64))
mint, src, dst, version = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, 7
rho, nonce, x, out_counter = b"\x44" * 64, b"\x55" * 16, 67, 5
transfer_entropy = b"\x66" * 64
inc = (0x1020304050607080).to_bytes(8, "little")

prk = hkdf_extract(b"pedx1/root", ikm); check("prk", prk)
k_es = PRF(prk, "pedx1/eseed", b"", 64); check("k_es", k_es)
k_r = PRF(prk, "pedx1/rhedge", b"", 64); check("k_r", k_r)
k_ae = PRF(prk, "pedx1/ae", b"", 64); check("k_ae", k_ae)
k_salt = PRF(prk, "pedx1/anchor-salt", b"", 64); check("k_salt", k_salt)
k_pr = PRF(prk, "pedx1/prover", b"", 64); check("k_pr", k_pr)
seed_X = PRF(prk, "pedx1/xwing", u32(version), 32); check("seed_X", seed_X)
_, _, pk_m, pk_x = xwing_keys(seed_X); ek = pk_m + pk_x; check("ek", ek)
ek_hash = sha256(ek); check("ek_hash", ek_hash)

credit_input = mint + src + u64(out_counter) + dst + u64(x) + nonce + rho + transfer_entropy
assert len(credit_input) == 256
r_mask = PRF(k_r, "pedx1/r", credit_input, 64); check("r_mask", r_mask)
r_int = int.from_bytes(xor(rho, r_mask), "little") % L
r = r_int.to_bytes(32, "little"); check("r", r)
C = commit(x, r_int); check("C", C)
eseed = PRF(k_es, "pedx1/eseed", nonce + mint + src + dst + u64(x) + r + ek_hash + u32(version), 64); check("eseed", eseed)
ss, ct = xwing_encaps_derand(ek, eseed); check("ct", ct); check("ss", ss)
results.append(("ct decapsulates to ss", xwing_decaps(seed_X, ct) == ss))
info = mint + src + dst + C + u32(version) + nonce + ek_hash + sha256(ct)
K = hkdf_expand(hkdf_extract(b"pedx1/chan", ss), info, 72); check("K", K)
enc = xor(u64(x), K[:8]) + xor(r, K[8:40]); check("enc", enc)
a = sha256(tag("pedx1/credit-anchor"), dst, C, u64(x), r, K[40:]); check("credit_anchor", a)

rest_dep = sha256(tag("pedx1/deposit"), u64(13)); check("rest_deposit", rest_dep)
body = sha256(tag("pedx1/transfer-body"), u32(version), ct, enc, nonce)
rest_tr = sha256(tag("pedx1/transfer"), body, a); check("rest_transfer", rest_tr)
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
og = sha256(tag("pedx1/overflow-genesis"), src, inc, u64(0)); check("overflow_genesis", og)
check("overflow_append", sha256(tag("pedx1/overflow"), og, C, m_ret))
check("A0", sha256(tag("pedx1/anchor"), mint, dst, inc, u64(0), u64(0), bytes(32), bytes(32)))
ctx = mint + dst + inc + u64(9)
pad = PRF(k_ae, "pedx1/ae", ctx + C, 40); check("owner_pad", pad)
check("ae", xor(u64(x) + r, pad))
salt = PRF(k_salt, "pedx1/anchor-salt", ctx, 32); check("salt", salt)
check("A", sha256(tag("pedx1/anchor"), ctx, u64(x), r, salt))

# A single U64 range for the commitment to amount 42 with opening 7.
prover_context = commit(42, 7) + bytes(7 * 32) + bytes([64]) + bytes(7)
prover_statement = prover_context + u64(42) + (7).to_bytes(32, "little")
rho_pr = bytes([0x63]) * 64
for i in (0, 1, 131):
    wide = PRF(k_pr, "pedx1/prover-scalar", prover_statement + rho_pr + u32(i), 64)
    check(f"s_{i}", (int.from_bytes(wide, "little") % L).to_bytes(32, "little"))

# Transfer proof for the remainder followed by the credit, using the same draw.
rem_x, rem_r = 101 - x, (1001 - r_int) % L
tx_context = commit(rem_x, rem_r) + C + bytes(6 * 32) + bytes([64, 64]) + bytes(6)
tx_statement = tx_context + u64(rem_x) + rem_r.to_bytes(32, "little") + u64(x) + r
for i in (0, 1, 259):
    wide = PRF(k_pr, "pedx1/prover-scalar", tx_statement + transfer_entropy + u32(i), 64)
    check(f"transfer_s_{i}", (int.from_bytes(wide, "little") % L).to_bytes(32, "little"))

text = "".join(f"{name} {value.hex()}\n" for name, value in derived)
bad = [n for n, ok in results if not ok]
for n, ok in results: print(("OK   " if ok else "FAIL ") + n)
if write:
    assert not bad, "refusing to write: a known-answer or consistency check failed"
    vector_path.write_text(text)
    print(f"\n{len(results)} checks pass; wrote {len(derived)} fields to {vector_path}")
    sys.exit(0)
same = text == vector_path.read_text()
print(f"\n{len(results) - len(bad)} of {len(results)} checks pass; vector file has {len(vec)} fields"
      + ("" if same else "; the file differs from the derived text (order, names or formatting)"))
sys.exit(1 if bad or not same else 0)
