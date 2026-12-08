"""Email authentication analyzer implementing SPF, DKIM, and DMARC verification."""

from email import message_from_bytes
from email.message import EmailMessage
from email.policy import default as email_default_policy
from email.utils import parseaddr
import ipaddress
import json
from pathlib import Path
import re
import dkim
import dns.exception
import dns.resolver

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DNS_RECORDS_PATH = PROJECT_ROOT / "keys" / "dns_records.json"
SAMPLES_DIR = PROJECT_ROOT / "samples"

QUALIFIER_STATUS_MAP = {
    "+": "Pass",
    "~": "Softfail",
    "-": "Fail",
    "?": "Fail",
}

IP_BRACKET_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]")
IP_PAREN_RE = re.compile(r"\(([0-9a-fA-F:.]+)\)")
RECEIVED_SPF_RESULT_RE = re.compile(
    r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)
RECEIVED_SPF_IP_RE = re.compile(r"client-ip=([0-9a-fA-F:.]+)", re.IGNORECASE)


class DNSLookup:
    """Resolve TXT/A/MX records via local mock dns_records.json with dnspython fallback."""

    def __init__(
        self,
        mock_records_path: Path = DEFAULT_DNS_RECORDS_PATH,
        dmarc_mode: str = "strict_enforcement",
        timeout: float = 1.5,
    ) -> None:
        self.timeout = timeout
        self.txt_records: dict[str, list[str]] = {}
        self._load_mock_records(mock_records_path, dmarc_mode)

        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

    def _load_mock_records(self, mock_records_path: Path, dmarc_mode: str) -> None:
        if not mock_records_path.exists():
            return

        data = json.loads(mock_records_path.read_text(encoding="utf-8"))
        spf = data.get("spf", {})
        if spf.get("record_name") and spf.get("value"):
            self.txt_records[spf["record_name"].lower().rstrip(".")] = [spf["value"]]

        dkim_rec = data.get("dkim", {})
        if dkim_rec.get("record_name") and dkim_rec.get("value"):
            self.txt_records[dkim_rec["record_name"].lower().rstrip(".")] = [
                dkim_rec["value"]
            ]

        dmarc = data.get("dmarc", {})
        dmarc_name = dmarc.get("record_name", "").lower().rstrip(".")
        dmarc_val = dmarc.get(dmarc_mode) or dmarc.get("strict_enforcement") or dmarc.get("monitoring")
        if dmarc_name and dmarc_val:
            self.txt_records[dmarc_name] = [dmarc_val]

    def query_txt(self, domain: str) -> list[str]:
        """Return TXT record strings for domain, checking local mock store first."""
        normalized = domain.lower().rstrip(".")
        if normalized in self.txt_records:
            return self.txt_records[normalized]

        try:
            answers = self._resolver.resolve(normalized, "TXT")
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            return []

        records: list[str] = []
        for rdata in answers:
            if hasattr(rdata, "strings"):
                joined = b"".join(rdata.strings).decode("utf-8", errors="replace")
            else:
                joined = str(rdata).strip('"')
            records.append(joined)
        return records

    def query_ips(self, domain: str, rdtype: str = "A") -> list[str]:
        """Resolve A/AAAA host addresses via dnspython."""
        normalized = domain.lower().rstrip(".")
        try:
            answers = self._resolver.resolve(normalized, rdtype)
            return [str(rdata) for rdata in answers]
        except dns.exception.DNSException:
            return []

    def query_mx_ips(self, domain: str) -> list[str]:
        """Resolve MX exchange hostnames to IPv4/IPv6 addresses."""
        normalized = domain.lower().rstrip(".")
        ips: list[str] = []
        try:
            mx_answers = self._resolver.resolve(normalized, "MX")
        except dns.exception.DNSException:
            return ips

        for mx in mx_answers:
            exchange = str(mx.exchange).rstrip(".")
            ips.extend(self.query_ips(exchange, "A"))
            ips.extend(self.query_ips(exchange, "AAAA"))
        return ips

    def dkim_dnsfunc(self, qname: bytes, timeout: float = 2.0) -> bytes | None:
        """dkimpy-compatible TXT lookup callback returning raw TXT record bytes."""
        name = qname.decode("ascii", errors="ignore").lower().rstrip(".")
        records = self.query_txt(name)
        for rec in records:
            if "DKIM1" in rec or "p=" in rec:
                return rec.encode("ascii")
        return records[0].encode("ascii") if records else None


def _extract_domain(header_value: str | None) -> str | None:
    """Extract lowercase domain from an RFC 5322 email header value."""
    if not header_value:
        return None
    _, addr = parseaddr(header_value)
    if "@" not in addr:
        return None
    return addr.rsplit("@", 1)[1].strip().lower()


def _parse_tag_list(header_value: str) -> dict[str, str]:
    """Parse semicolon-delimited tag=value pairs (DKIM-Signature / DMARC)."""
    tags: dict[str, str] = {}
    for part in header_value.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = re.sub(r"\s+", "", value.strip())
    return tags


def _valid_ip(candidate: str) -> str | None:
    """Validate and normalize an IPv4 or IPv6 string."""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _extract_client_ip(msg: EmailMessage) -> str | None:
    """Extract connecting sender IP from Received or Received-SPF headers."""
    received_headers = msg.get_all("Received", [])
    for header in received_headers:
        for pattern in (IP_BRACKET_RE, IP_PAREN_RE):
            for match in pattern.findall(header):
                ip = _valid_ip(match)
                if ip:
                    return ip

    for spf_header in msg.get_all("Received-SPF", []):
        match = RECEIVED_SPF_IP_RE.search(spf_header)
        if match:
            ip = _valid_ip(match.group(1))
            if ip:
                return ip
    return None


def _evaluate_spf_record(
    client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    domain: str,
    dns_lookup: DNSLookup,
    depth: int = 0,
) -> tuple[str | None, str]:
    """Recursively evaluate SPF record mechanisms against client_ip."""
    if depth > 10:
        return "Fail", "SPF lookup limit (10) exceeded"

    txt_records = dns_lookup.query_txt(domain)
    spf_record = next(
        (rec for rec in txt_records if rec.lower().startswith("v=spf1")),
        None,
    )
    if not spf_record:
        return None, f"No SPF record found for {domain}"

    tokens = spf_record.split()[1:]
    for token in tokens:
        if token.startswith(("redirect=", "exp=")):
            if token.startswith("redirect="):
                target = token.split("=", 1)[1]
                return _evaluate_spf_record(client_ip, target, dns_lookup, depth + 1)
            continue

        qualifier = "+"
        mechanism = token
        if token[0] in QUALIFIER_STATUS_MAP:
            qualifier = token[0]
            mechanism = token[1:]

        status = QUALIFIER_STATUS_MAP[qualifier]
        mech_lower = mechanism.lower()

        if mech_lower == "all":
            return status, f"Matched '{token}' in {domain} SPF record ({spf_record})"

        if mech_lower.startswith(("ip4:", "ip6:")):
            network_str = mechanism.split(":", 1)[1]
            try:
                network = ipaddress.ip_network(network_str, strict=False)
                if client_ip.version == network.version and client_ip in network:
                    return status, f"IP {client_ip} matched {token} in {domain} SPF record"
            except ValueError:
                continue

        elif mech_lower.startswith("include:"):
            target_domain = mechanism.split(":", 1)[1]
            sub_status, _ = _evaluate_spf_record(
                client_ip, target_domain, dns_lookup, depth + 1
            )
            if sub_status == "Pass":
                return status, f"IP {client_ip} matched include:{target_domain}"

        elif mech_lower == "a" or mech_lower.startswith("a:"):
            target = mechanism.split(":", 1)[1] if ":" in mechanism else domain
            host_ips = dns_lookup.query_ips(target, "A") + dns_lookup.query_ips(target, "AAAA")
            if str(client_ip) in host_ips:
                return status, f"IP {client_ip} matched 'a' record for {target}"

        elif mech_lower == "mx" or mech_lower.startswith("mx:"):
            target = mechanism.split(":", 1)[1] if ":" in mechanism else domain
            if str(client_ip) in dns_lookup.query_mx_ips(target):
                return status, f"IP {client_ip} matched 'mx' record for {target}"

    return "Fail", f"No matching SPF mechanism for IP {client_ip} in {domain}"


def evaluate_spf(msg: EmailMessage, dns_lookup: DNSLookup) -> dict:
    """Validate sender IP against Return-Path/From domain SPF policy."""
    spf_domain = _extract_domain(msg.get("Return-Path")) or _extract_domain(msg.get("From"))
    client_ip_str = _extract_client_ip(msg)
    received_spf = msg.get("Received-SPF")

    if not spf_domain:
        return {
            "status": "Fail",
            "ip": client_ip_str,
            "domain": None,
            "reason": "Missing Return-Path and From domains for SPF check",
        }

    if not client_ip_str:
        if received_spf:
            match = RECEIVED_SPF_RESULT_RE.match(received_spf)
            if match:
                raw_verdict = match.group(1).lower()
                mapped = "Pass" if raw_verdict == "pass" else ("Softfail" if raw_verdict == "softfail" else "Fail")
                return {
                    "status": mapped,
                    "ip": None,
                    "domain": spf_domain,
                    "reason": f"Evaluated from Received-SPF header: {received_spf.strip()}",
                }
        return {
            "status": "Fail",
            "ip": None,
            "domain": spf_domain,
            "reason": "Could not extract connecting client IP from Received headers",
        }

    client_ip = ipaddress.ip_address(client_ip_str)
    status, reason = _evaluate_spf_record(client_ip, spf_domain, dns_lookup)

    if status is None:
        if received_spf:
            match = RECEIVED_SPF_RESULT_RE.match(received_spf)
            if match:
                raw_verdict = match.group(1).lower()
                mapped = "Pass" if raw_verdict == "pass" else ("Softfail" if raw_verdict == "softfail" else "Fail")
                return {
                    "status": mapped,
                    "ip": client_ip_str,
                    "domain": spf_domain,
                    "reason": f"No live SPF record for {spf_domain}; used Received-SPF ({raw_verdict})",
                }
        return {
            "status": "Fail",
            "ip": client_ip_str,
            "domain": spf_domain,
            "reason": reason,
        }

    return {
        "status": status,
        "ip": client_ip_str,
        "domain": spf_domain,
        "reason": reason,
    }


def evaluate_dkim(raw_bytes: bytes, msg: EmailMessage, dns_lookup: DNSLookup) -> dict:
    """Verify DKIM-Signature cryptographic integrity using dkimpy."""
    dkim_header = msg.get("DKIM-Signature")
    if not dkim_header:
        return {
            "status": "Fail",
            "selector": None,
            "domain": None,
            "signature_valid": False,
            "reason": "No DKIM-Signature header present",
        }

    tags = _parse_tag_list(dkim_header)
    selector = tags.get("s")
    domain = tags.get("d")

    try:
        verified = bool(dkim.verify(raw_bytes, dnsfunc=dns_lookup.dkim_dnsfunc))
        reason = (
            f"Valid RSA-SHA256 signature for {selector}._domainkey.{domain}"
            if verified
            else f"Cryptographic signature/body-hash mismatch for {selector}._domainkey.{domain}"
        )
    except Exception as exc:
        verified = False
        reason = f"DKIM verification error ({type(exc).__name__}): {exc}"

    return {
        "status": "Pass" if verified else "Fail",
        "selector": selector,
        "domain": domain,
        "signature_valid": verified,
        "reason": reason,
    }


def _organizational_domain(domain: str) -> str:
    """Return simplified organizational domain (last 2 DNS labels)."""
    parts = domain.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _domains_align(from_domain: str | None, auth_domain: str | None, mode: str = "r") -> bool:
    """Check DMARC domain alignment under strict ('s') or relaxed ('r') mode."""
    if not from_domain or not auth_domain:
        return False
    f_dom = from_domain.lower().rstrip(".")
    a_dom = auth_domain.lower().rstrip(".")
    if mode == "s":
        return f_dom == a_dom
    return _organizational_domain(f_dom) == _organizational_domain(a_dom)


def _lookup_dmarc_record(from_domain: str, dns_lookup: DNSLookup) -> dict[str, str]:
    """Query DMARC TXT record for _dmarc.<from_domain> or organizational domain."""
    candidates = [f"_dmarc.{from_domain}"]
    org_domain = _organizational_domain(from_domain)
    if org_domain != from_domain:
        candidates.append(f"_dmarc.{org_domain}")

    for qname in candidates:
        for rec in dns_lookup.query_txt(qname):
            if rec.lower().startswith("v=dmarc1"):
                return _parse_tag_list(rec)
    return {}


def evaluate_dmarc(
    from_domain: str | None,
    spf_result: dict,
    dkim_result: dict,
    dns_lookup: DNSLookup,
) -> dict:
    """Evaluate DMARC alignment and apply domain policy disposition."""
    if not from_domain:
        return {
            "status": "Fail",
            "policy_applied": "none",
            "alignment_spf": False,
            "alignment_dkim": False,
            "final_verdict": "REJECTED",
        }

    dmarc_tags = _lookup_dmarc_record(from_domain, dns_lookup)
    is_subdomain = from_domain != _organizational_domain(from_domain)
    policy = dmarc_tags.get("sp" if is_subdomain and "sp" in dmarc_tags else "p", "none").lower()
    if policy not in {"none", "quarantine", "reject"}:
        policy = "none"

    aspf_mode = dmarc_tags.get("aspf", "r").lower()
    adkim_mode = dmarc_tags.get("adkim", "r").lower()

    alignment_spf = _domains_align(from_domain, spf_result.get("domain"), aspf_mode)
    alignment_dkim = _domains_align(from_domain, dkim_result.get("domain"), adkim_mode)

    spf_auth_pass = spf_result.get("status") == "Pass" and alignment_spf
    dkim_auth_pass = dkim_result.get("status") == "Pass" and alignment_dkim
    dmarc_pass = spf_auth_pass or dkim_auth_pass

    if dmarc_pass:
        status = "Pass"
        final_verdict = "PASSED"
    else:
        status = "Fail"
        if policy == "reject":
            final_verdict = "REJECTED"
        elif policy == "quarantine":
            final_verdict = "QUARANTINED"
        else:
            final_verdict = "PASSED"

    return {
        "status": status,
        "policy_applied": policy,
        "alignment_spf": alignment_spf,
        "alignment_dkim": alignment_dkim,
        "final_verdict": final_verdict,
    }


def analyze_email(
    raw_email_str: str,
    mock_records_path: Path = DEFAULT_DNS_RECORDS_PATH,
    dmarc_mode: str = "strict_enforcement",
) -> dict:
    """Parse raw email headers and perform SPF, DKIM, and DMARC verification."""
    raw_bytes = (
        raw_email_str.encode("utf-8", errors="replace")
        if isinstance(raw_email_str, str)
        else raw_email_str
    )
    msg = message_from_bytes(raw_bytes, policy=email_default_policy)

    dns_lookup = DNSLookup(
        mock_records_path=mock_records_path,
        dmarc_mode=dmarc_mode,
    )

    from_header = msg.get("From", "")
    from_domain = _extract_domain(from_header)

    spf_result = evaluate_spf(msg, dns_lookup)
    dkim_result = evaluate_dkim(raw_bytes, msg, dns_lookup)
    dmarc_result = evaluate_dmarc(from_domain, spf_result, dkim_result, dns_lookup)

    return {
        "headers": {
            "from": from_header,
            "to": msg.get("To", ""),
            "subject": msg.get("Subject", ""),
            "date": msg.get("Date", ""),
        },
        "spf": spf_result,
        "dkim": {
            "status": dkim_result["status"],
            "selector": dkim_result["selector"],
            "domain": dkim_result["domain"],
            "signature_valid": dkim_result["signature_valid"],
        },
        "dmarc": dmarc_result,
    }


def _print_summary_table(results: list[tuple[str, dict]]) -> None:
    """Print a formatted verification summary table to stdout."""
    headers = ("Sample File", "From", "SPF", "DKIM", "DMARC", "Policy", "Align(S/D)", "Verdict")
    rows = []
    for filename, res in results:
        spf = res["spf"]
        dkim_res = res["dkim"]
        dmarc = res["dmarc"]
        _, from_addr = parseaddr(res["headers"]["from"])
        align_str = f"{'Y' if dmarc['alignment_spf'] else 'N'}/{'Y' if dmarc['alignment_dkim'] else 'N'}"
        rows.append(
            (
                filename,
                from_addr or res["headers"]["from"],
                f"{spf['status']} ({spf['ip'] or 'N/A'})",
                dkim_res["status"],
                dmarc["status"],
                dmarc["policy_applied"],
                align_str,
                dmarc["final_verdict"],
            )
        )

    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows))
        for i in range(len(headers))
    ]
    fmt = " | ".join(f"{{:<{w}}}" for w in widths)
    divider = "-+-".join("-" * w for w in widths)

    print("\n" + "=" * len(divider))
    print("SECURE EMAIL AUTHENTICATION GATEWAY - VERIFICATION REPORT")
    print("=" * len(divider))
    print(fmt.format(*headers))
    print(divider)
    for row in rows:
        print(fmt.format(*row))
    print("=" * len(divider))

    for filename, res in results:
        print(f"\n[{filename}]")
        print(f"  Subject : {res['headers']['subject']}")
        print(f"  SPF     : {res['spf']['status']} - {res['spf']['reason']}")
        print(
            f"  DKIM    : {res['dkim']['status']} "
            f"(selector={res['dkim']['selector']}, domain={res['dkim']['domain']}, "
            f"valid={res['dkim']['signature_valid']})"
        )
        print(
            f"  DMARC   : {res['dmarc']['status']} "
            f"(policy={res['dmarc']['policy_applied']}, "
            f"align_spf={res['dmarc']['alignment_spf']}, "
            f"align_dkim={res['dmarc']['alignment_dkim']}) -> {res['dmarc']['final_verdict']}"
        )


def main() -> None:
    sample_files = sorted(SAMPLES_DIR.glob("*.eml"))
    if not sample_files:
        print(f"No .eml sample files found in {SAMPLES_DIR}. Run src/signer.py first.")
        return

    results: list[tuple[str, dict]] = []
    for sample_path in sample_files:
        raw_content = sample_path.read_bytes().decode("utf-8", errors="replace")
        analysis = analyze_email(raw_content)
        results.append((sample_path.name, analysis))

    _print_summary_table(results)


if __name__ == "__main__":
    main()

