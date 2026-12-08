"""Email synthesis, DKIM signing, and adversarial test vector generator."""

from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from pathlib import Path
import dkim

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PRIVATE_KEY_PATH = PROJECT_ROOT / "keys" / "dkim_private.pem"
SAMPLES_DIR = PROJECT_ROOT / "samples"

DEFAULT_DOMAIN = "example.com"
DEFAULT_SELECTOR = "mail"
SIGNED_HEADERS = [b"From", b"To", b"Subject", b"Date", b"Message-ID"]


def build_raw_email(
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    return_path: str,
    sender_ip: str,
    helo_host: str,
    date_header: str | None = None,
    message_id: str | None = None,
) -> bytes:
    """Build an RFC 5322 compliant raw email message with SMTP CRLF line endings."""
    msg = EmailMessage(policy=SMTP)
    msg_date = date_header or formatdate(localtime=False)
    msg_id = message_id or make_msgid(domain=DEFAULT_DOMAIN)

    msg["Return-Path"] = f"<{return_path}>"
    msg["Received"] = (
        f"from {helo_host} ({helo_host} [{sender_ip}]) "
        f"by mx-gateway.{DEFAULT_DOMAIN} with ESMTPS; {msg_date}"
    )
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = msg_date
    msg["Message-ID"] = msg_id
    msg.set_content(body, subtype="plain", charset="utf-8")

    return msg.as_bytes(policy=SMTP)


def sign_email(
    raw_email: bytes,
    private_key_path: Path = DEFAULT_PRIVATE_KEY_PATH,
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
    include_headers: list[bytes] | None = None,
) -> bytes:
    """Sign an RFC 5322 raw email using dkimpy and prepend the DKIM-Signature header."""
    if not private_key_path.exists():
        raise FileNotFoundError(
            f"DKIM private key not found at {private_key_path}. Run src/keygen.py first."
        )

    private_key_pem = private_key_path.read_bytes()
    headers_to_sign = include_headers or SIGNED_HEADERS

    dkim_header = dkim.sign(
        message=raw_email,
        selector=selector.encode("ascii"),
        domain=domain.encode("ascii"),
        privkey=private_key_pem,
        canonicalize=(b"relaxed", b"simple"),
        signature_algorithm=b"rsa-sha256",
        include_headers=headers_to_sign,
        linesep=b"\r\n",
    )

    return dkim_header + raw_email


def generate_test_vectors(
    samples_dir: Path = SAMPLES_DIR,
    private_key_path: Path = DEFAULT_PRIVATE_KEY_PATH,
) -> list[Path]:
    """Generate and save 4 synthetic email authentication test vectors (.eml)."""
    samples_dir.mkdir(parents=True, exist_ok=True)
    saved_files: list[Path] = []

    # 1. Valid authenticated email (SPF Pass, DKIM Pass, DMARC Pass)
    valid_raw = build_raw_email(
        from_addr="Security Operations <security@example.com>",
        to_addr="Engineering Team <eng@example.com>",
        subject="Weekly Security Digest - Q4 Infrastructure Review",
        body=(
            "Hello Engineering Team,\n\n"
            "All production mail relays passed scheduled SPF, DKIM, and DMARC checks.\n"
            "No anomalous spoofing attempts were observed during this window.\n\n"
            "Regards,\n"
            "Security Operations\n"
        ),
        return_path="security@example.com",
        sender_ip="192.0.2.1",
        helo_host="mail.example.com",
        date_header="Wed, 09 Dec 2026 00:45:00 +0000",
        message_id="<20261209004500.001@example.com>",
    )
    valid_signed = sign_email(valid_raw, private_key_path=private_key_path)
    valid_path = samples_dir / "1_valid_authenticated.eml"
    valid_path.write_bytes(valid_signed)
    saved_files.append(valid_path)

    # 2. SPF spoofed email (Unauthorized sender IP 203.0.113.50, no valid DKIM)
    spf_spoofed_raw = build_raw_email(
        from_addr="Corporate Finance <finance@example.com>",
        to_addr="Accounts Payable <ap@example.com>",
        subject="URGENT: Immediate Wire Transfer Approval Required",
        body=(
            "Hi AP Team,\n\n"
            "Please process an urgent vendor settlement of $48,500 today.\n"
            "Confirm once the wire reference is generated.\n\n"
            "Thanks,\n"
            "Finance Desk\n"
        ),
        return_path="finance@example.com",
        sender_ip="203.0.113.50",
        helo_host="unknown-relay.attacker.invalid",
        date_header="Wed, 09 Dec 2026 00:46:00 +0000",
        message_id="<20261209004600.002@example.com>",
    )
    spf_spoofed_path = samples_dir / "2_spf_spoofed.eml"
    spf_spoofed_path.write_bytes(spf_spoofed_raw)
    saved_files.append(spf_spoofed_path)

    # 3. DKIM tampered email (Valid initial signature, subject & body altered in transit)
    tamper_base_raw = build_raw_email(
        from_addr="Billing Department <billing@example.com>",
        to_addr="Vendor Relations <vendors@example.com>",
        subject="Invoice #INV-2026-884 Remittance Confirmation",
        body=(
            "Dear Partner,\n\n"
            "Remittance for Invoice #INV-2026-884 should be sent to:\n"
            "Account Number: 000123456789 (Verified Treasury Bank)\n\n"
            "Thank you,\n"
            "Billing Department\n"
        ),
        return_path="billing@example.com",
        sender_ip="192.0.2.1",
        helo_host="mail.example.com",
        date_header="Wed, 09 Dec 2026 00:47:00 +0000",
        message_id="<20261209004700.003@example.com>",
    )
    tamper_signed = sign_email(tamper_base_raw, private_key_path=private_key_path)
    tampered_email = tamper_signed.replace(
        b"Subject: Invoice #INV-2026-884 Remittance Confirmation",
        b"Subject: Invoice #INV-2026-884 Remittance Confirmation [UPDATED ACCOUNT]",
    ).replace(
        b"Account Number: 000123456789 (Verified Treasury Bank)",
        b"Account Number: 999888777666 (Offshore Redirect Account)",
    )
    tampered_path = samples_dir / "3_dkim_tampered.eml"
    tampered_path.write_bytes(tampered_email)
    saved_files.append(tampered_path)

    # 4. DMARC reject email (Both SPF and DKIM unaligned/failed -> strict p=reject)
    dmarc_unaligned_raw = build_raw_email(
        from_addr="Executive Office <ceo@example.com>",
        to_addr="HR Payroll <payroll@example.com>",
        subject="Confidential: W-2 & Payroll Export Request",
        body=(
            "Hi Payroll,\n\n"
            "Send the complete employee payroll and tax archive to my external address.\n"
            "Handle this immediately.\n\n"
            "CEO\n"
        ),
        return_path="bounce@untrusted-mailer.net",
        sender_ip="198.51.100.77",
        helo_host="relay.untrusted-mailer.net",
        date_header="Wed, 09 Dec 2026 00:48:00 +0000",
        message_id="<20261209004800.004@untrusted-mailer.net>",
    )
    forged_unaligned_dkim = (
        b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=untrusted-mailer.net;\r\n"
        b" i=@untrusted-mailer.net; q=dns/txt; s=promo; t=1796757480;\r\n"
        b" h=from : to : subject : date : message-id;\r\n"
        b" bh=InvalidBodyHashForForgedUnalignedMessage==;\r\n"
        b" b=InvalidSignaturePayloadNotMatchingAnyAuthorizedKey==\r\n"
    )
    dmarc_reject_path = samples_dir / "4_dmarc_reject.eml"
    dmarc_reject_path.write_bytes(forged_unaligned_dkim + dmarc_unaligned_raw)
    saved_files.append(dmarc_reject_path)

    return saved_files


def main() -> None:
    saved = generate_test_vectors()
    print(f"Successfully generated {len(saved)} email test vectors:")
    for path in saved:
        print(f"  - {path} ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

