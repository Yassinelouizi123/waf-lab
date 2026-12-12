import unittest

from waf import inspect


class RuleTests(unittest.TestCase):
    def test_attacks_are_detected(self):
        self.assertEqual(inspect("/?id=1%27+OR+1%3D1--"), "sqli")
        self.assertEqual(inspect("/?id=1 UNION SELECT user,password FROM users"), "sqli")
        self.assertEqual(inspect("/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E"), "xss")
        self.assertEqual(inspect("/?page=..%2F..%2Fetc%2Fpasswd"), "traversal")

    def test_normal_requests_pass(self):
        for path in ("/", "/login.php", "/?q=select+a+plan&sort=price"):
            self.assertIsNone(inspect(path))


if __name__ == "__main__":
    unittest.main()
