import unittest
from unittest.mock import Mock, patch

import requests

import breach_check


class TestBreachCheck(unittest.TestCase):
    def test_only_prefix_is_sent(self):
        prefix, suffix = breach_check.split_hash("password")
        self.assertEqual(len(prefix), 5)
        self.assertNotIn("password", prefix)

        fake = Mock()
        fake.text = f"{suffix}:12345\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"
        fake.raise_for_status = Mock()

        with patch("breach_check.requests.get", return_value=fake) as mock_get, \
             patch("breach_check._load_cache", return_value={}), \
             patch("breach_check._save_cache"):
            count, error = breach_check.check_breach("password")

        self.assertIsNone(error)
        self.assertEqual(count, 12345)
        called_url = mock_get.call_args[0][0]
        self.assertTrue(called_url.endswith("/" + prefix))
        self.assertNotIn(suffix, called_url)

    def test_not_breached(self):
        fake = Mock()
        fake.text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"
        fake.raise_for_status = Mock()

        with patch("breach_check.requests.get", return_value=fake), \
             patch("breach_check._load_cache", return_value={}), \
             patch("breach_check._save_cache"):
            count, error = breach_check.check_breach("a-very-unique-sample-passphrase-9182")

        self.assertIsNone(error)
        self.assertEqual(count, 0)

    def test_offline_friendly_error(self):
        with patch("breach_check.requests.get", side_effect=requests.ConnectionError), \
             patch("breach_check._load_cache", return_value={}):
            count, error = breach_check.check_breach("password")

        self.assertIsNone(count)
        self.assertIn("Could not reach", error)


if __name__ == "__main__":
    unittest.main()
