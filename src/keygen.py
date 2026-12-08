"""Generate a 2048-bit RSA key pair for DKIM email signing."""

import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = PROJECT_ROOT / "keys"
PRIVATE_KEY_PATH = KEYS_DIR / "dkim_private.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "dkim_public.pem"
RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def generate_dkim_keypair(
    private_key_path: Path = PRIVATE_KEY_PATH,
    public_key_path: Path = PUBLIC_KEY_PATH,
    key_size: int = RSA_KEY_SIZE,
) -> tuple[Path, Path]:
    """Generate an RSA key pair and write PEM-encoded private and public keys."""
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path.write_bytes(private_pem)
    if os.name != "nt":
        os.chmod(private_key_path, 0o600)

    public_key_path.write_bytes(public_pem)
    return private_key_path, public_key_path


def main() -> None:
    private_path, public_path = generate_dkim_keypair()
    print(f"Generated {RSA_KEY_SIZE}-bit RSA DKIM key pair:")
    print(f"  Private key: {private_path}")
    print(f"  Public key:  {public_path}")


if __name__ == "__main__":
    main()

