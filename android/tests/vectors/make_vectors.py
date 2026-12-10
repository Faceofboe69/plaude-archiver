"""Make cross-check vectors for the C# core, from Python `cryptography` and the original
plaud_ble_pull.py (its Ogg writer and its PLAUD.AI decrypter are the reference).

    python tests/vectors/make_vectors.py tests/vectors/out   (from the android folder)

Writes vectors.json plus a test RSA key, a reference Ogg file and a PLAUD.AI file built from it.
"""
import base64
import json
import os
import struct
import sys
import types

# The original plaud_ble_pull.py sits at the repository root, above android/.
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)
# plaud_ble_pull imports bleak at the top; the parts used here do not need it.
sys.modules.setdefault("bleak", types.SimpleNamespace(BleakClient=None, BleakScanner=None))
import plaud_ble_pull as ref  # noqa: E402

from cryptography.fernet import Fernet  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402

FERNET_KEY = b"8rRmMCskL3NaUiGr-UsmEEeI8NKH-ZfeGbpRGqSLpuI="


def chacha20(key, nonce12, counter, data):
    c = Cipher(algorithms.ChaCha20(key, struct.pack("<I", counter) + nonce12), mode=None)
    return c.encryptor().update(data)


def main(out):
    os.makedirs(out, exist_ok=True)
    rnd = os.urandom
    v = {}

    # RSA key pair, PKCS#8 like gen_key.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()).decode()
    pub_pem = priv.public_key().public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    open(os.path.join(out, "test_private.pem"), "w").write(priv_pem)
    open(os.path.join(out, "test_public.pem"), "w").write(pub_pem)
    open(os.path.join(out, "test_private_pkcs1.pem"), "w").write(priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode())

    # Fernet, the way the API encrypts replies.
    body = json.dumps({"status": 0, "data": {"signature": {"881ABCDEF0123456": "c2ln"}}}).encode()
    v["fernet"] = {"token": Fernet(FERNET_KEY).encrypt(body).decode(), "plain": body.decode()}

    # Plain ChaCha20 with a counter that is not 0 or 1, over several blocks.
    k, n, ctr, pt = rnd(32), rnd(12), 7, rnd(1000)
    v["chacha20"] = {"key": k.hex(), "nonce": n.hex(), "counter": ctr, "plain": pt.hex(),
                     "cipher": chacha20(k, n, ctr, pt).hex()}

    # ChaCha20-Poly1305 session packet: seq 2 || packet, fixed nonce + AAD (protocol 20).
    sk, sn, sa = rnd(32), rnd(12), rnd(12)
    inner = bytes([1, 26, 0]) + rnd(9)
    sealed = ChaCha20Poly1305(sk).encrypt(sn, struct.pack("<I", 2) + inner, sa)
    v["session"] = {"key": sk.hex(), "nonce": sn.hex(), "aad": sa.hex(), "inner": inner.hex(), "sealed_seq2": sealed.hex()}

    # Reference Ogg Opus stream from the original script's writer: 3 s of 80-byte frames.
    frames = [bytes([0xB8]) + rnd(79) for _ in range(150)]
    ogg_path = os.path.join(out, "reference.ogg")
    ref.write_ogg_opus(ogg_path, frames)
    ogg = open(ogg_path, "rb").read()

    # A PLAUD.AI version-1 file around that Ogg, encrypted to the test key.
    content_key, fnonce, fctr = rnd(32), rnd(12), 1
    hdr = bytearray(512)
    hdr[0:8] = b"PLAUD.AI"
    struct.pack_into("<HHI", hdr, 8, 1, 512, 0)
    hdr[16:48] = b"userid_0123456789abcdef0123456789"[:32]
    struct.pack_into("<HHHI", hdr, 48, 1, 1, 1, 3)
    struct.pack_into("<I", hdr, 128, fctr)
    hdr[132:144] = fnonce
    hdr[256:512] = priv.public_key().encrypt(content_key, padding.PKCS1v15())
    plaud = bytes(hdr) + chacha20(content_key, fnonce, fctr, ogg)
    open(os.path.join(out, "reference.plaud"), "wb").write(plaud)
    # The original script must decrypt it back to the same Ogg, or the vector is wrong.
    assert ref.decrypt_plaud_file(plaud, priv_pem.encode()) == ogg, "reference decrypt mismatch"

    json.dump(v, open(os.path.join(out, "vectors.json"), "w"), indent=1)
    # The same values as flat hex, for the Java tests (no JSON library on a plain JVM).
    with open(os.path.join(out, "vectors.properties"), "w") as f:
        f.write(f"fernet.token={v['fernet']['token']}\n")
        f.write(f"fernet.plain={v['fernet']['plain'].encode().hex()}\n")
        for k in ("key", "nonce", "counter", "plain", "cipher"):
            f.write(f"chacha20.{k}={v['chacha20'][k]}\n")
        for k in ("key", "nonce", "aad", "inner", "sealed_seq2"):
            f.write(f"session.{k}={v['session'][k]}\n")
    print(f"wrote vectors to {out}: ogg {len(ogg)} B, plaud {len(plaud)} B")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "out"))
