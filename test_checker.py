import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from password_checker import check_password
from password_checker.checker import (
    character_pool_size,
    check_breaches,
    format_duration,
    score_from_entropy,
)
from password_checker.cli import main


class TestCommonPasswords(unittest.TestCase):
    def test_exact_common_password_is_very_weak(self):
        result = check_password("password")
        self.assertEqual(result.score, 0)
        self.assertTrue(any("common" in w for w in result.warnings))

    def test_leetspeak_variant_is_caught(self):
        self.assertEqual(check_password("P@ssw0rd").score, 0)

    def test_trailing_digits_and_symbols_are_caught(self):
        self.assertEqual(check_password("Dragon2024!").score, 0)

    def test_common_word_inside_longer_password(self):
        result = check_password("XmypasswordZ")
        self.assertTrue(any("commonly used password as part" in w for w in result.warnings))


class TestPatterns(unittest.TestCase):
    def test_repeated_characters(self):
        result = check_password("aaaaaaaaaaaa")
        self.assertEqual(result.score, 0)
        self.assertTrue(any("repeated" in w for w in result.warnings))

    def test_sequences(self):
        result = check_password("abcdefgh12345")
        self.assertLess(result.score, 2)
        self.assertTrue(any("sequence" in w for w in result.warnings))

    def test_keyboard_walk(self):
        result = check_password("asdfghjk")
        self.assertTrue(any("keyboard" in w for w in result.warnings))

    def test_year(self):
        result = check_password("Kx#mq1998")
        self.assertTrue(any("year" in w for w in result.warnings))


class TestStrongPasswords(unittest.TestCase):
    def test_random_password_is_strong(self):
        result = check_password("t7#Vq9!mZ2@wLp4$")
        self.assertEqual(result.score, 4)
        self.assertEqual(result.warnings, [])

    def test_long_passphrase_is_strong(self):
        self.assertGreaterEqual(check_password("violin-cactus-orbit-meadow").score, 3)

    def test_short_password_is_capped(self):
        self.assertLessEqual(check_password("x#9Q!").score, 1)


class TestHelpers(unittest.TestCase):
    def test_empty_password(self):
        result = check_password("")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.length, 0)

    def test_pool_size(self):
        self.assertEqual(character_pool_size("abc"), 26)
        self.assertEqual(character_pool_size("aB1"), 62)
        self.assertEqual(character_pool_size("aB1!"), 95)

    def test_score_thresholds(self):
        self.assertEqual(score_from_entropy(10), 0)
        self.assertEqual(score_from_entropy(30), 1)
        self.assertEqual(score_from_entropy(50), 2)
        self.assertEqual(score_from_entropy(70), 3)
        self.assertEqual(score_from_entropy(100), 4)

    def test_format_duration(self):
        self.assertEqual(format_duration(0.5), "less than a second")
        self.assertEqual(format_duration(90), "1 minute")
        self.assertEqual(format_duration(7200), "2 hours")
        self.assertEqual(format_duration(1e20), "more than a million years")

    def test_password_is_not_stored_in_result(self):
        result = check_password("hunter2-secret-value")
        self.assertNotIn("hunter2-secret-value", json.dumps(result.__dict__))


class TestBreachCheck(unittest.TestCase):
    """Uses a fake HTTP response so the tests never touch the network."""

    @staticmethod
    def _fake_response(body: str):
        response = mock.MagicMock()
        response.read.return_value = body.encode()
        response.__enter__.return_value = response
        return response

    def test_breached_password_found(self):
        # SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nABCDEF:2"
        with mock.patch("urllib.request.urlopen", return_value=self._fake_response(body)) as m:
            self.assertEqual(check_breaches("password"), 9545824)
            # Only the 5-character hash prefix is sent.
            self.assertTrue(m.call_args[0][0].full_url.endswith("/range/5BAA6"))

    def test_breach_forces_score_to_zero(self):
        with mock.patch("password_checker.checker.check_breaches", return_value=3):
            result = check_password("t7#Vq9!mZ2@wLp4$", check_breach=True)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.breach_count, 3)

    def test_password_not_in_breaches(self):
        with mock.patch("urllib.request.urlopen", return_value=self._fake_response("ABCDEF:2")):
            self.assertEqual(check_breaches("something-unique"), 0)


class TestCli(unittest.TestCase):
    def test_json_output(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("sys.stderr"):
            main(["password", "--json"])
        data = json.loads(out.getvalue())
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["label"], "Very weak")


if __name__ == "__main__":
    unittest.main()
