import os
import sys
import unittest


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from predict import classify_phishing_probability
from fast_feature_extractor import MODEL_FEATURES, extract_fast_features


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

    def test_www_and_root_slash_do_not_change_model_features(self):
        apex = extract_fast_features("https://google.com")
        extension_url = extract_fast_features("https://www.google.com/")
        apex_features = {key: apex[key] for key in MODEL_FEATURES}
        extension_features = {key: extension_url[key] for key in MODEL_FEATURES}
        self.assertEqual(apex_features, extension_features)

    def test_path_and_query_do_not_change_model_features(self):
        root = extract_fast_features("https://www.google.com/")
        page = extract_fast_features("https://google.com/search?q=weather")
        self.assertEqual(
            {key: root[key] for key in MODEL_FEATURES},
            {key: page[key] for key in MODEL_FEATURES},
        )


if __name__ == "__main__":
    unittest.main()
