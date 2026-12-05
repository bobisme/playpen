import unittest

import app


class AppTest(unittest.TestCase):
    def test_digest(self):
        self.assertEqual(len(app.digest("x")), 16)

    def test_stable(self):
        self.assertEqual(app.digest("a"), app.digest("a"))


if __name__ == "__main__":
    unittest.main()
