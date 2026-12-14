import unittest
from src.analyzer import analyze_password, estimate_entropy, generate_password


class TestPasswordAnalyzer(unittest.TestCase):
    def test_weak_common_password(self):
        report = analyze_password("password123")
        self.assertEqual(report.rating, "weak")
        self.assertTrue(any("common" in s.lower() for s in report.suggestions))

    def test_strong_generated_password(self):
        pwd = generate_password(length=20)
        self.assertEqual(len(pwd), 20)
        report = analyze_password(pwd)
        self.assertIn(report.rating, ("strong", "very-strong"))

    def test_empty_entropy(self):
        self.assertEqual(estimate_entropy(""), 0.0)

    def test_invalid_length(self):
        with self.assertRaises(ValueError):
            generate_password(length=4)


if __name__ == "__main__":
    unittest.main()
