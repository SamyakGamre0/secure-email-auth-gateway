"""Format SPF, DKIM, and DMARC DNS TXT records and export them to JSON."""

import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = PROJECT_ROOT / "keys"
PUBLIC_KEY_PATH = KEYS_DIR / "dkim_public.pem"
OUTPUT_JSON_PATH = KEYS_DIR / "dns_records.json"

DEFAULT_DOMAIN = "example.com"
DEFAULT_SELECTOR = "mail"
DEFAULT_SPF_RECORD = "v=spf1 ip4:192.0.2.1 include:_spf.example.com -all"
DMARC_MONITORING_RECORD = (
    "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; pct=100"
)
DMARC_ENFORCEMENT_RECORD = (
    "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com; pct=100; adkim=s; aspf=s"
)


def extract_dkim_base64_key(public_key_path: Path = PUBLIC_KEY_PATH) -> str:
    """Load a PEM public key and return its DER SubjectPublicKeyInfo as base64."""
    if not public_key_path.exists():
        raise FileNotFoundError(
            f"Public key not found at {public_key_path}. Run src/keygen.py first."
        )

    public_key = serialization.load_pem_public_key(public_key_path.read_bytes())
    der_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der_bytes).decode("ascii")


def build_dns_records(
    public_key_path: Path = PUBLIC_KEY_PATH,
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
) -> dict:
    """Build structured SPF, DKIM, and DMARC DNS records."""
    dkim_b64 = extract_dkim_base64_key(public_key_path)
    dkim_host = f"{selector}._domainkey.{domain}"
    dkim_txt = f"v=DKIM1; k=rsa; p={dkim_b64}"

    return {
        "domain": domain,
        "spf": {
            "record_name": domain,
            "record_type": "TXT",
            "value": DEFAULT_SPF_RECORD,
        },
        "dkim": {
            "selector": selector,
            "record_name": dkim_host,
            "record_type": "TXT",
            "key_type": "rsa",
            "value": dkim_txt,
        },
        "dmarc": {
            "record_name": f"_dmarc.{domain}",
            "record_type": "TXT",
            "progression": [
                {
                    "stage": "monitoring",
                    "policy": "none",
                    "description": "Collect aggregate reports without impacting mail delivery.",
                    "value": DMARC_MONITORING_RECORD,
                },
                {
                    "stage": "strict_enforcement",
                    "policy": "reject",
                    "description": "Reject unauthenticated messages with strict DKIM and SPF alignment.",
                    "value": DMARC_ENFORCEMENT_RECORD,
                },
            ],
            "monitoring": DMARC_MONITORING_RECORD,
            "strict_enforcement": DMARC_ENFORCEMENT_RECORD,
        },
    }


def export_dns_records(
    records: dict,
    output_path: Path = OUTPUT_JSON_PATH,
) -> Path:
    """Write DNS records dictionary to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return output_path


def print_dns_records(records: dict) -> None:
    """Print SPF, DKIM, and DMARC records in a clean, readable format."""
    separator = "=" * 72
    print(separator)
    print(f"Email Authentication DNS Records for {records['domain']}")
    print(separator)

    spf = records["spf"]
    print("\n[1] SPF Record")
    print(f"  Host:  {spf['record_name']}")
    print(f"  Type:  {spf['record_type']}")
    print(f"  Value: {spf['value']}")

    dkim = records["dkim"]
    print("\n[2] DKIM Record")
    print(f"  Host:  {dkim['record_name']}")
    print(f"  Type:  {dkim['record_type']}")
    print(f"  Value: {dkim['value']}")

    dmarc = records["dmarc"]
    print("\n[3] DMARC Policy Progression")
    print(f"  Host:  {dmarc['record_name']}")
    print(f"  Type:  {dmarc['record_type']}")
    for idx, stage in enumerate(dmarc["progression"], start=1):
        label = stage["stage"].replace("_", " ").title()
        print(f"  Phase {idx} ({label} | p={stage['policy']}):")
        print(f"    Purpose: {stage['description']}")
        print(f"    Value:   {stage['value']}")

    print(f"\n{separator}")


def main() -> None:
    records = build_dns_records()
    output_path = export_dns_records(records)
    print_dns_records(records)
    print(f"Exported DNS records to: {output_path}")


if __name__ == "__main__":
    main()

