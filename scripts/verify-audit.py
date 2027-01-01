"""Verify the independent audit KDF and wire vector from existing public fixtures."""
import hashlib
import hmac
from pathlib import Path


def read_hex(lines):
    return {k: bytes.fromhex(v) for k, v in (line.split() for line in lines if line)}


def tag(label):
    return bytes([len(label)]) + label


def h(key, message):
    return hmac.digest(key, message, "sha512")


def digest(message):
    return hashlib.sha256(message).digest()


vectors = Path(__file__).resolve().parent.parent / "pedx-core/vectors"
p = read_hex((vectors / "pedx-protocol.txt").read_text().splitlines())
x = read_hex((vectors / "x-wing-draft-11.txt").read_text().splitlines()[:5])
transfer = (p["C"] + (7).to_bytes(4, "little") + (9).to_bytes(8, "little") +
            p["ct"] + p["enc"] + bytes([0x55]) * 16 + p["credit_anchor"] + bytes(80))
assert len(transfer) == 1332
ctx = digest(tag(b"pedx1/audit/context") + b"".join(bytes([i]) * 32 for i in (17, 34, 51)) +
             transfer + digest(x["ek"]) + (3).to_bytes(4, "little") + x["ct"])
prk = h(tag(b"pedx1/audit/keys"), x["ss"])
first = h(prk, ctx + bytes([1]))
material = first + h(prk, first + ctx + bytes([2]))[:40]
plain = (67).to_bytes(8, "little") + p["r"]
masked = bytes(a ^ b for a, b in zip(plain, material[:40], strict=True))
mac = hmac.digest(material[40:], tag(b"pedx1/audit/tag") + ctx + masked, "sha256")[:16]
envelope = x["ct"] + masked + mac
assert len(envelope) == 1176
print("audit envelope SHA-256", digest(envelope).hex())
expected = (vectors / "audit.sha256").read_text().strip()
assert digest(envelope).hex() == expected
print("audit KDF and serialization OK")
