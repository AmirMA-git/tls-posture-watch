import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tls_watch  # noqa: E402


class TestTlsPostureWatch(unittest.TestCase):
    def test_grading_and_prometheus_export(self) -> None:
        self.assertEqual(tls_watch.grade_posture(60, "TLSv1.3", []), "A")
        self.assertEqual(tls_watch.grade_posture(60, "TLSv1.3", ["content-security-policy", "x-frame-options"]), "B")
        self.assertEqual(tls_watch.grade_posture(5, "TLSv1.3", []), "F")
        self.assertEqual(tls_watch.grade_posture(90, "TLSv1.1", []), "F")

        sample = tls_watch.EndpointPosture("am-alimadadi.com", 443, "TLSv1.3", 72, "am-alimadadi.com", [], "A")
        prom = tls_watch.render_prometheus([sample])
        self.assertIn('tls_posture_cert_days_remaining{host="am-alimadadi.com",tls="TLSv1.3"} 72', prom)


if __name__ == "__main__":
    unittest.main()
