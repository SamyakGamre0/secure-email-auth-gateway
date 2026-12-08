# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

An end-to-end **Email Authentication Gateway & Cryptographic Header Analyzer** implementing **SPF** (Sender Policy Framework), **DKIM** (DomainKeys Identified Mail with 2048-bit RSA-SHA256 signing/verification), and **DMARC** (Domain-based Message Authentication, Reporting, and Conformance) alignment and policy enforcement.

The project provides:
- Automated 2048-bit RSA DKIM key generation (`src/keygen.py`)
- Standards-compliant SPF, DKIM, and DMARC DNS TXT record synthesis (`src/dns_records.py`)
- RFC 5322 email synthesis, DKIM signing, and adversarial spoofing/tampering test vector generation (`src/signer.py`)
- Local-mock + live `dnspython` cryptographic verification & DMARC alignment engine (`src/analyzer.py`)
- FastAPI + Tailwind CSS security operations web dashboard (`app/main.py`, `app/templates/index.html`)
- Command-line email inspection utility (`cli.py`) and automated `unittest` suite (`test_gateway.py`)

---

## Architectural Overview

Modern **Business Email Compromise (BEC)**, CEO fraud, and credential phishing campaigns exploit the lack of built-in sender authentication in legacy SMTP. Because SMTP separates the envelope sender (`Return-Path` / RFC 5321 `MAIL FROM`) from the display sender (`From:` / RFC 5322 header), attackers can trivially forge executive or finance addresses unless receiving gateways enforce layered authentication.

This gateway implements **defense-in-depth** across three complementary protocols:

```text
Incoming RFC 5322 Email
   │
   ├──► [1] SPF Check (src/analyzer.py)
   │      • Extracts connecting client IP from Received / Received-SPF headers
   │      • Evaluates Return-Path domain's SPF TXT mechanisms (ip4, ip6, include, a, mx, all)
   │      • Output: Pass | Softfail | Fail
   │
   ├──► [2] DKIM Verification (dkimpy + 2048-bit RSA)
   │      • Parses DKIM-Signature tags (s=, d=, h=, bh=, b=)
   │      • Resolves <selector>._domainkey.<domain> public key (local mock or live DNS)
   │      • Verifies RSA-SHA256 signature & body hash integrity
   │      • Output: Pass | Fail
   │
   └──► [3] DMARC Alignment & Disposition Engine
          • Checks strict (s) or relaxed (r) domain alignment against RFC 5322 From:
          • Requires authenticated Pass + Alignment on SPF OR DKIM
          • Applies domain DMARC policy (p=none | p=quarantine | p=reject)
          • Final Verdict: PASSED | QUARANTINED | REJECTED
```

### Why All Three Protocols Matter Together
1. **SPF** prevents unauthorized IP relays from sending mail on behalf of a domain's envelope `Return-Path`, but does not protect message contents in transit or validate the visible `From:` header on its own.
2. **DKIM** cryptographically binds signed headers (`From`, `To`, `Subject`, `Date`, `Message-ID`) and the message body to a domain's private key, detecting in-transit tampering even across mail forwarders.
3. **DMARC** closes the gap between envelope/signing identities and the user-visible `From:` header via **identifier alignment** (`aspf`, `adkim`) and gives domain owners deterministic enforcement (`none`, `quarantine`, `reject`) plus aggregate reporting (`rua`).

---

## Repository Structure

```text
secure-email-auth-gateway/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI server & REST endpoints (/, /api/analyze, /api/samples/{id})
│   ├── static/                  # Static assets directory
│   └── templates/
│       └── index.html           # Interactive Tailwind CSS security dashboard
├── keys/
│   ├── dkim_private.pem         # Generated 2048-bit RSA PKCS#8 private key
│   ├── dkim_public.pem          # Generated SubjectPublicKeyInfo PEM public key
│   └── dns_records.json         # Exported SPF, DKIM, and DMARC TXT records
├── samples/
│   ├── 1_valid_authenticated.eml
│   ├── 2_spf_spoofed.eml
│   ├── 3_dkim_tampered.eml
│   └── 4_dmarc_reject.eml
├── src/
│   ├── analyzer.py              # SPF, DKIM, and DMARC verification engine
│   ├── dns_records.py           # DNS TXT record formatter & JSON exporter
│   ├── keygen.py                # 2048-bit RSA DKIM keypair generator
│   └── signer.py                # RFC 5322 email builder, DKIM signer & test vector generator
├── cli.py                       # Command-line email verification tool
├── test_gateway.py              # Automated unittest verification suite
├── requirements.txt             # Python dependencies
├── .gitignore
└── README.md
```

---

## DNS Configuration Reference

Running `src/keygen.py` followed by `src/dns_records.py` generates cryptographic keys and exports DNS TXT records to `keys/dns_records.json`.

### 1. Authorized SPF TXT Record
- **Record Name**: `example.com`
- **Record Type**: `TXT`
- **Value**:
  ```text
  v=spf1 ip4:192.0.2.1 include:_spf.example.com -all
  ```
  Authorizes `192.0.2.1` and mechanisms included under `_spf.example.com`, while explicitly failing (`-all`) all other sending hosts.

### 2. 2048-bit RSA DKIM Public Key Record
- **Record Name**: `mail._domainkey.example.com`
- **Record Type**: `TXT`
- **Format**:
  ```text
  v=DKIM1; k=rsa; p=<base64_der_subject_public_key_info>
  ```
  Published from `keys/dkim_public.pem` for selector `mail` so receiving MTAs can cryptographically verify signatures produced with `keys/dkim_private.pem`.

### 3. DMARC Policy Rollout Strategy
- **Record Name**: `_dmarc.example.com`
- **Record Type**: `TXT`

| Phase | Purpose | TXT Record Value |
| :--- | :--- | :--- |
| **Phase 1: Monitoring** | Collect aggregate RUA reports without affecting delivery (`p=none`). | `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; pct=100` |
| **Phase 2: Strict Enforcement** | Reject unauthenticated messages and require strict SPF & DKIM alignment (`p=reject; adkim=s; aspf=s`). | `v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com; pct=100; adkim=s; aspf=s` |

---

## Setup & Usage Guide

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. Generate Keys, DNS Records & Sample Vectors (Optional Regeneration)
```powershell
python src/keygen.py
python src/dns_records.py
python src/signer.py
```

### 3. Run the Web Dashboard
Start the FastAPI application with Uvicorn from the repository root:
```powershell
uvicorn app.main:app --reload
```
Open `http://127.0.0.1:8000` in your browser to load test vectors, inspect raw headers, toggle DMARC policy modes (`strict_enforcement` vs `monitoring`), and view real-time SPF, DKIM, and DMARC verdicts.

**API Endpoints:**
- `GET /` — Interactive Tailwind CSS dashboard
- `GET /api/samples/{sample_id}` — Returns raw `.eml` text for sample `1`–`4`
- `POST /api/analyze` — Accepts JSON `{"raw_email": "...", "dmarc_mode": "strict_enforcement"}` and returns structured SPF, DKIM, DMARC, and extracted header JSON

### 4. Run the CLI Utility
Analyze any `.eml` file directly from the terminal:
```powershell
python cli.py --file samples/1_valid_authenticated.eml
```
Optional flags:
- `--dmarc-mode monitoring` — Evaluate against `p=none` monitoring policy instead of `p=reject`
- `--json` — Emit raw JSON analysis output

### 5. Run Automated Unit Tests
```powershell
python -m unittest test_gateway.py
```

---

## Security Test Scenarios Matrix

The 4 synthetic test vectors in `samples/` validate gateway behavior under legitimate delivery and real-world spoofing/tampering attacks:

| Sample File | Attack / Test Scenario | Sending IP & Alignment | SPF | DKIM | DMARC (`p=reject`) | Final Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `samples/1_valid_authenticated.eml` | Legitimate authenticated corporate email | `192.0.2.1` (`Return-Path` & `d=` aligned to `example.com`) | **Pass** | **Pass** (`valid=True`) | **Pass** (`align_spf=True`, `align_dkim=True`) | **PASSED** |
| `samples/2_spf_spoofed.eml` | Unauthorized relay spoofing `finance@example.com` | `203.0.113.50` (`Return-Path` `example.com`, no `DKIM-Signature`) | **Fail** (`-all`) | **Fail** (no signature) | **Fail** (`align_spf=True`, `align_dkim=False`) | **REJECTED** |
| `samples/3_dkim_tampered.eml` | Subject & bank account tampered in transit after signing | `192.0.2.1` (authorized IP; signed `example.com` payload altered post-signing) | **Pass** | **Fail** (`valid=False`, hash/sig mismatch) | **Pass** (via aligned SPF per RFC 7489; DKIM integrity alert raised) | **PASSED** *(DKIM Fail flagged)* |
| `samples/4_dmarc_reject.eml` | Executive spoofing with unaligned domain & forged DKIM | `198.51.100.77` (`Return-Path` & `d=untrusted-mailer.net` vs `From: ceo@example.com`) | **Fail** | **Fail** (`valid=False`) | **Fail** (`align_spf=False`, `align_dkim=False`) | **REJECTED** |
