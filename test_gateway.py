"""Automated unit tests for the Secure Email Authentication Gateway."""

from pathlib import Path
import unittest

from src.analyzer import analyze_email

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"


def _read_sample(filename: str) -> str:
    sample_path = SAMPLES_DIR / filename
    return sample_path.read_bytes().decode("utf-8", errors="replace")


class TestEmailAuthenticationGateway(unittest.TestCase):
    """Verify SPF, DKIM, and DMARC verdicts across all generated test vectors."""

    def test_valid_authenticated_email_passes_dmarc(self) -> None:
        raw_email = _read_sample("1_valid_authenticated.eml")
        result = analyze_email(raw_email)

        self.assertEqual(result["spf"]["status"], "Pass")
        self.assertEqual(result["spf"]["ip"], "192.0.2.1")
        self.assertEqual(result["dkim"]["status"], "Pass")
        self.assertTrue(result["dkim"]["signature_valid"])
        self.assertTrue(result["dmarc"]["alignment_spf"])
        self.assertTrue(result["dmarc"]["alignment_dkim"])
        self.assertEqual(result["dmarc"]["status"], "Pass")
        self.assertEqual(result["dmarc"]["final_verdict"], "PASSED")

    def test_spf_spoofed_email_fails_spf(self) -> None:
        raw_email = _read_sample("2_spf_spoofed.eml")
        result = analyze_email(raw_email)

        self.assertEqual(result["spf"]["status"], "Fail")
        self.assertEqual(result["spf"]["ip"], "203.0.113.50")
        self.assertEqual(result["dkim"]["status"], "Fail")
        self.assertEqual(result["dmarc"]["final_verdict"], "REJECTED")

    def test_dkim_tampered_email_fails_dkim(self) -> None:
        raw_email = _read_sample("3_dkim_tampered.eml")
        result = analyze_email(raw_email)

        self.assertEqual(result["dkim"]["status"], "Fail")
        self.assertFalse(result["dkim"]["signature_valid"])
        self.assertEqual(result["dkim"]["selector"], "mail")
        self.assertEqual(result["dkim"]["domain"], "example.com")

    def test_dmarc_reject_email_is_rejected(self) -> None:
        raw_email = _read_sample("4_dmarc_reject.eml")
        result = analyze_email(raw_email)

        self.assertEqual(result["spf"]["status"], "Fail")
        self.assertEqual(result["dkim"]["status"], "Fail")
        self.assertFalse(result["dmarc"]["alignment_spf"])
        self.assertFalse(result["dmarc"]["alignment_dkim"])
        self.assertEqual(result["dmarc"]["status"], "Fail")
        self.assertEqual(result["dmarc"]["policy_applied"], "reject")
        self.assertEqual(result["dmarc"]["final_verdict"], "REJECTED")

    def test_dmarc_monitoring_mode_allows_with_report(self) -> None:
        raw_email = _read_sample("4_dmarc_reject.eml")
        result = analyze_email(raw_email, dmarc_mode="monitoring")

        self.assertEqual(result["dmarc"]["status"], "Fail")
        self.assertEqual(result["dmarc"]["policy_applied"], "none")
        self.assertEqual(result["dmarc"]["final_verdict"], "PASSED")


if __name__ == "__main__":
    unittest.main()

