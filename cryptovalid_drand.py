# SPDX-License-Identifier: AGPL-3.0-or-later
"""The signature of one round of drand's quicknet chain, checked with the standard library only (SPEC §19 rule 16).

BLS12-381 with the signature in G1 (48 bytes) and the public key in G2: draft-irtf-cfrg-bls-signature-07, CoreVerify,
ciphersuite BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_, hash to curve of RFC 9380 §8.8.1. The key is fixed here: the
only chain accepted is quicknet. Every value handled is public, so nothing here runs in constant time: this code must
never sign or hold a secret.

A part of cryptovalid_beacon.py, which is experimental (README, "Core and experimental modules")."""
import hashlib
from typing import Optional

# quicknet, read on 2026-12-11 from api.drand.sh, api2.drand.sh, api3.drand.sh, drand.cloudflare.com and drand's sources
# (drand/drand common/chain/info_test.go, drand/drand-client lib/defaults.ts, drand/tlock-js src/drand/defaults.ts)
CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
GENESIS = 1692803367   # seconds since 1970 of round 1
PERIOD = 3             # seconds
DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"

P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001   # the order of G1 and G2
X = 0xd201000000010000   # the curve's parameter is -X
# an element of Fp2 is (a, b) for a + b*u, u^2 = -1; the points of G2 are (x, y), affine, on y^2 = x^3 + 4(1 + u)
G2 = ((0x024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8,
       0x13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e),
      (0x0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801,
       0x0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be))
PUBLIC_KEY = ((0x0d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a,
               0x03cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d106451),
              (0x0e5db2b6bfbb01c867749cadffca88b36c24f3012ba09fc4d3022c5c37dce0f977d3adb5d183c7477c442b1f04515273,
               0x01a714f2edb74119a2f2b0d5a7c75ba902d163700a61bc224ededd8e63aef7be1aaf8e93d7a9718b047ccddb3eb5d68b))

# RFC 9380 §8.8.1: the curve E' 11-isogenous to BLS12-381 G1, and Appendix E.2: the isogeny, lowest degree first
A = 0x144698a3b8e9433d693a02c96d4982b0ea985383ee66a8d8e8981aefd881ac98936f8da0e0f97f5cf428082d584c1d
B = 0x12e2908d11688030018b12e8753eee3b2016c1f0f24f4070a0b9c14fcef35ef55a23215a316ceaa5d1cc48e98e172be0
Z = 11
ISOGENY = (   # x numerator, x denominator, y numerator, y denominator
    (
        0x11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7,
        0x17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb,
        0xd54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0,
        0x1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861,
        0xe99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9,
        0x1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983,
        0xd6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84,
        0x17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e,
        0x80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317,
        0x169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e,
        0x10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b,
        0x6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229),
    (
        0x8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c,
        0x12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff,
        0xb2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19,
        0x3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8,
        0x13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e,
        0xe7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5,
        0x772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a,
        0x14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e,
        0xa10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641,
        0x95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a,
        1),
    (
        0x90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33,
        0x134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696,
        0xcc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6,
        0x1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb,
        0x8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb,
        0x16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0,
        0x4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2,
        0x987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29,
        0x9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587,
        0xe1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30,
        0x19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132,
        0x18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e,
        0xb182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8,
        0x245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133,
        0x5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b,
        0x15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604),
    (
        0x16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1,
        0x1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d,
        0x58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2,
        0x16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416,
        0xbe0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d,
        0x8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac,
        0x166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c,
        0x16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9,
        0x1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a,
        0x167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55,
        0x4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8,
        0xaccbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092,
        0xad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc,
        0x2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7,
        0xe0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f,
        1),
)


# ───────────────────────────────────────────── G1: affine points (x, y) over Fp, None for the point at infinity

def add(p1, p2):
    """the sum of two points of y^2 = x^3 + 4"""
    if p1 is None or p2 is None:
        return p1 or p2
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        m = 3 * x1 * x1 * pow(2 * y1, -1, P)
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P)
    x3 = (m * m - x1 - x2) % P
    return x3, (m * (x1 - x3) - y1) % P


def mul(k: int, pt):
    out = None
    for bit in bin(k)[2:]:
        out = add(out, out)
        if bit == "1":
            out = add(out, pt)
    return out


def decode_g1(b: bytes):
    """the point of a compressed signature: the one encoding of a point of order R, not the identity (ValueError with the
    reason otherwise): the draft's §2.7 steps 1-3 with the encoding of its Appendix A"""
    if len(b) != 48:
        raise ValueError("not 48 bytes")
    if not b[0] & 0x80:
        raise ValueError("not a compressed point")
    if b[0] & 0x40:
        raise ValueError("the point at infinity")
    x = int.from_bytes(b, "big") & ((1 << 381) - 1)
    if x >= P:
        raise ValueError("x is not below the field's prime")
    y2 = (x * x * x + 4) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("not a point of the curve")
    if (y > P - y) != bool(b[0] & 0x20):
        y = P - y
    if mul(R, (x, y)) is not None:
        raise ValueError("not in the subgroup of order r")
    return x, y


# ───────────────────────────────────────────── RFC 9380: hash_to_curve, BLS12381G1_XMD:SHA-256_SSWU_RO_

def expand_message_xmd(msg: bytes, dst: bytes, n: int) -> bytes:
    """§5.3.1 with SHA-256, for a `dst` of at most 255 bytes"""
    dst += bytes([len(dst)])
    b0 = hashlib.sha256(bytes(64) + msg + n.to_bytes(2, "big") + b"\x00" + dst).digest()
    out = b = hashlib.sha256(b0 + b"\x01" + dst).digest()
    for i in range(2, (n + 31) // 32 + 1):
        b = hashlib.sha256(bytes(x ^ y for x, y in zip(b0, b)) + bytes([i]) + dst).digest()
        out += b
    return out[:n]


def map_to_curve(u: int):
    """§6.6.3: simplified SWU on E' (§6.6.2), then the isogeny to y^2 = x^3 + 4"""
    t = (Z * Z * pow(u, 4, P) + Z * u * u) % P
    x = -B * pow(A, -1, P) * (1 + pow(t, -1, P)) % P if t else B * pow(Z * A, -1, P) % P
    g = (x * x * x + A * x + B) % P
    y = pow(g, (P + 1) // 4, P)
    if y * y % P != g:
        x = Z * u * u * x % P
        y = pow(x * x * x + A * x + B, (P + 1) // 4, P)
    if y % 2 != u % 2:
        y = P - y
    v = []
    for coefficients in ISOGENY:
        n = 0
        for c in reversed(coefficients):
            n = (n * x + c) % P
        v.append(n)
    return v[0] * pow(v[1], -1, P) % P, y * v[2] * pow(v[3], -1, P) % P


def hash_to_g1(msg: bytes, dst: bytes = DST):
    b = expand_message_xmd(msg, dst, 128)
    q0, q1 = (map_to_curve(int.from_bytes(b[i:i + 64], "big") % P) for i in (0, 64))
    return mul(X + 1, add(q0, q1))


# ───────────────────────────────────────────── the pairing: Fp12 = Fp2[w] / (w^6 - (1 + u)), a list of six Fp2

def f2_mul(s, t):
    return (s[0] * t[0] - s[1] * t[1]) % P, (s[0] * t[1] + s[1] * t[0]) % P


def f2_inv(s):
    n = pow(s[0] * s[0] + s[1] * s[1], -1, P)
    return s[0] * n % P, -s[1] * n % P


def f12_mul(f, g):
    re, im = [0] * 11, [0] * 11
    for j, (c, d) in enumerate(g):
        if c or d:
            for i, (a, b) in enumerate(f):
                re[i + j] += a * c - b * d
                im[i + j] += a * d + b * c
    for i in range(5):   # w^(i + 6) = (1 + u) * w^i
        re[i] += re[i + 6] - im[i + 6]
        im[i] += re[i + 6] + im[i + 6]
    return [(re[i] % P, im[i] % P) for i in range(6)]


ONE = [(1, 0)] + [(0, 0)] * 5
FROBENIUS = [(1, 0)]   # (1 + u)^(i * (P - 1) / 6), i = 0..5
_e, _g, _s = (P - 1) // 6, (1, 0), (1, 1)
while _e:
    _g, _s, _e = f2_mul(_g, _s) if _e & 1 else _g, f2_mul(_s, _s), _e >> 1
for _ in range(5):
    FROBENIUS.append(f2_mul(FROBENIUS[-1], _g))


def frobenius(f, n: int = 1):
    """f^(P^n)"""
    for _ in range(n):
        f = [f2_mul((a, -b), c) for (a, b), c in zip(f, FROBENIUS)]
    return f


def f12_pow(f, k: int):
    out = f
    for bit in bin(k)[3:]:
        out = f12_mul(out, out)
        if bit == "1":
            out = f12_mul(out, f)
    return out


def miller_step(t, q, pt):
    """(t + q, the line through t and q at pt times w^3): the factor w^3 is in Fp4 and the final exponentiation ends it"""
    (x1, y1), (x2, y2), (px, py) = t, q, pt
    if t == q:
        a, b = f2_mul(x1, x1)
        m = f2_mul((3 * a, 3 * b), f2_inv((2 * y1[0], 2 * y1[1])))
    else:
        m = f2_mul((y2[0] - y1[0], y2[1] - y1[1]), f2_inv((x2[0] - x1[0], x2[1] - x1[1])))
    a, b = f2_mul(m, m)
    x3 = (a - x1[0] - x2[0]) % P, (b - x1[1] - x2[1]) % P
    a, b = f2_mul(m, (x1[0] - x3[0], x1[1] - x3[1]))
    c, d = f2_mul(m, x1)
    line = [(c - y1[0], d - y1[1]), (0, 0), (-m[0] * px, -m[1] * px), (py, 0), (0, 0), (0, 0)]
    return (x3, ((a - y1[0]) % P, (b - y1[1]) % P)), line


def pairings_cancel(pairs) -> bool:
    """e(p1, q1) * e(p2, q2) * ... == 1, for points of order R: p in G1, q in G2"""
    f, ts = ONE, [q for _, q in pairs]
    for bit in bin(X)[3:]:
        f = f12_mul(f, f)
        for i, (p, q) in enumerate(pairs):
            ts[i], line = miller_step(ts[i], ts[i], p)
            f = f12_mul(f, line)
            if bit == "1":
                ts[i], line = miller_step(ts[i], q, p)
                f = f12_mul(f, line)
    # f is not conjugated for the parameter's sign: f == 1 and 1/f == 1 after the exponentiation are one condition
    g = f12_mul(frobenius(f, 6), f12_inv(f))                                          # ^(P^6 - 1)
    g = f12_mul(frobenius(g, 2), g)                                                   # ^(P^2 + 1)
    # 3(P^4 - P^2 + 1)/R = (x - 1)^2 (x + P)(x^2 + P^2 - 1) + 3 with x = -X; R is prime to 3. Here 1/h = h^(P^6)
    h = f12_pow(f12_pow(g, X + 1), X + 1)
    h = f12_mul(frobenius(f12_pow(h, X), 6), frobenius(h))
    h = f12_mul(f12_mul(f12_pow(f12_pow(h, X), X), frobenius(h, 2)), frobenius(h, 6))
    return f12_mul(h, f12_mul(g, f12_mul(g, g))) == ONE


def f12_inv(f):
    """f^(P + P^2 + ... + P^11) over the norm of f, which is in Fp"""
    c = ONE
    for _ in range(11):
        c = frobenius(f12_mul(c, f))
    n = pow(f12_mul(c, f)[0][0], -1, P)
    return [(a * n % P, b * n % P) for a, b in c]


def signature_problem(round_number: int, signature: bytes) -> Optional[str]:
    """None when `signature` is quicknet's signature of the round, the reason otherwise"""
    try:
        s = decode_g1(signature)
    except ValueError as e:
        return str(e)
    h = hash_to_g1(hashlib.sha256(round_number.to_bytes(8, "big")).digest())
    if not pairings_cancel([((s[0], P - s[1]), G2), (h, PUBLIC_KEY)]):
        return "not the chain key's signature of this round"
    return None
