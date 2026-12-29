#!/usr/bin/env python3
# Offline ETHFALCON-512 test signer for the post-quantum vault tests.
# Uses the ZKNox ETHFALCON Python reference (MIT, (c) ZKNOX) and the KAT secret key of
# test/ethfalcon512-KAT.rsp (count 0). Test-only; not part of the deployed system.
# Usage: sign_ethfalcon.py <messages_json_file>   (JSON array of hex messages)
#    or: sign_ethfalcon.py --kat                  (emit decoded KAT vectors 0..2)
import sys, json
sys.path.insert(0, "/workspace/pq-falcon-work/ETHFALCON/pythonref")
from falcon import SecretKey, HEAD_LEN, SALT_LEN, Params
from keccak_prng import KeccakPRNG
from encoding import decompress
from falcon_codec import trim_i8_decode, complete_private, MAX_FG_BITS, MAX_FG_BITS_FG
from common import falcon_compact, q
from polyntt.poly import Poly
from eth_abi import encode

N = 512
KAT = "/workspace/pq-falcon-work/ethfalcon512-KAT.rsp"

def load_kats():
    vecs, cur = [], {}
    for line in open(KAT):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        cur[k] = v
        if k == "sm":
            vecs.append(cur); cur = {}
    return vecs

def sk_from_kat(sk_hex):
    b = bytes.fromhex(sk_hex)
    assert b[0] == 0x50 + 9
    fg_bits, FG_bits = MAX_FG_BITS[9], MAX_FG_BITS_FG[9]
    u = 1
    lf = (N * fg_bits + 7) // 8
    lF = (N * FG_bits + 7) // 8
    f = trim_i8_decode(b[u:u+lf], N, fg_bits); u += lf
    g = trim_i8_decode(b[u:u+lf], N, fg_bits); u += lf
    F = trim_i8_decode(b[u:u+lF], N, FG_bits); u += lF
    assert u == len(b)
    G = complete_private(f, g, F, N)
    sk = SecretKey(N, polys=[f, g, F, G])
    return sk

def compact_hex(words):
    return "0x" + b"".join(int(w).to_bytes(32, "big") for w in words).hex()

def pubkey_encoded(sk):
    ntth = falcon_compact(Poly([c % q for c in sk.public_key().pk], q).ntt())
    return "0x" + encode(["uint256[]"], [ntth]).hex()

def sig_encoded(sig):
    salt = sig[HEAD_LEN:HEAD_LEN + SALT_LEN]
    s2 = decompress(sig[HEAD_LEN + SALT_LEN:], Params[N]["sig_bytelen"] - HEAD_LEN - SALT_LEN, N)
    s2 = [e % q for e in s2]
    return "0x" + salt.hex() + compact_hex(falcon_compact(s2))[2:]

kats = load_kats()
sk = sk_from_kat(kats[0]["sk"])
pk = pubkey_encoded(sk)

if sys.argv[1] == "--kat":
    out = []
    for v in kats[:3]:
        sm = bytes.fromhex(v["sm"]); mlen = int(v["mlen"])
        salt = sm[2:42]; msg = sm[42:42+mlen]
        # rebuild python-format signature: header || salt || compressed
        header = sm[42+mlen:43+mlen]
        comp = sm[43+mlen:]
        sig = header + salt + comp
        # public key from this vector
        # ethfalcon512-KAT.rsp stores pk in the NIST 14-bit format (0x09 || 512 x 14 bits, 897 bytes),
        # coefficient domain: decode, then convert to the NTT domain used by the on-chain verifier.
        pkb = bytes.fromhex(v["pk"]); assert pkb[0] == 0x09 and len(pkb) == 897
        bits = "".join(format(x, "08b") for x in pkb[1:])
        coeffs = [int(bits[i:i+14], 2) % q for i in range(0, N * 14, 14)]
        coeffs = Poly(coeffs, q).ntt()
        out.append({"count": int(v["count"]), "message": "0x" + msg.hex(),
                    "signature": sig_encoded(sig),
                    "publicKey": "0x" + encode(["uint256[]"], [falcon_compact(coeffs)]).hex()})
    print(json.dumps(out))
else:
    msgs = json.load(open(sys.argv[1]))
    res = []
    for m in msgs:
        data = bytes.fromhex(m[2:] if m.startswith("0x") else m)
        rnd = sk.signing_randombytes(data, context=b"xq-test", deterministic=True)
        sig = sk.sign(data, randombytes=rnd, xof=KeccakPRNG)
        assert sk.public_key().verify(data, sig, xof=KeccakPRNG)
        res.append({"message": "0x" + data.hex(), "signature": sig_encoded(sig), "publicKey": pk})
    print(json.dumps(res))
