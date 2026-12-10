"""Verify the signer's raw Ed448ph output with OpenSSL on original messages."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def verify_openssl(message, public_key, signature):
    """Check original bytes and reject changed bytes and pure Ed448."""
    if len(public_key) != 57 or len(signature) != 114:
        raise ValueError("unexpected Ed448 public key or signature length")
    openssl = os.environ.get("OPENSSL") or "openssl"
    # SubjectPublicKeyInfo for id-Ed448, with no algorithm parameters.
    spki_prefix = bytes.fromhex("3043300506032b6571033a00")
    with tempfile.TemporaryDirectory(dir="build") as directory:
        root = Path(directory)
        (root / "key.der").write_bytes(spki_prefix + public_key)
        (root / "sig").write_bytes(signature)
        (root / "message").write_bytes(message)
        (root / "changed").write_bytes(message + b"\0")
        base = [openssl, "pkeyutl", "-verify", "-rawin", "-pubin",
                "-keyform", "DER", "-inkey", str(root / "key.der"),
                "-sigfile", str(root / "sig")]
        subprocess.run(base + ["-in", str(root / "message"),
                               "-pkeyopt", "instance:Ed448ph"], check=True)
        for file, variant in (("changed", "Ed448ph"), ("message", "Ed448")):
            result = subprocess.run(
                base + ["-in", str(root / file), "-pkeyopt", f"instance:{variant}"],
                capture_output=True, check=False)
            if result.returncode == 0:
                raise RuntimeError(f"OpenSSL accepted {file} as {variant}")
    print("OpenSSL verified Ed448ph and rejected the changed message and pure Ed448")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        output = subprocess.check_output([sys.argv[1], "--emit"])
        verify_openssl(b"abc", output[:57], output[57:])
    elif len(sys.argv) == 4:
        message, key, signature = (Path(arg).read_bytes() for arg in sys.argv[1:])
        verify_openssl(message, key, signature)
    else:
        sys.exit("usage: interop.py CRYPTO_TEST | MESSAGE PUBLIC_KEY SIGNATURE")
