"""The numbers in the README follow from the logs in results/."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import check  # noqa: E402


class ReadmeNumbers(unittest.TestCase):
    def test_every_number_follows_from_the_logs(self):
        for what, _, got, want in check.numbers():
            with self.subTest(what):
                self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
