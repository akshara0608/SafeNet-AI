import os
import sys
import unittest


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from predict import classify_phishing_probability


class ClassificationThresholdTests(unittest.TestCase):
    def test_probability_bands_and_boundaries(self):
        cases = (
            (0, "Legitimate"),
            (29.99, "Legitimate"),
            (30, "Suspicious"),
            (69.99, "Suspicious"),
            (70, "Phishing"),
            (100, "Phishing"),
        )

        for probability, expected in cases:
            with self.subTest(probability=probability):
                self.assertEqual(
                    classify_phishing_probability(probability),
                    expected,
                )


if __name__ == "__main__":
    unittest.main()
