import unittest

from app.converter import KeyConverter, KeyFormat


class KeyConverterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.converter = KeyConverter()
        self.sample_hex = "01" * 32

    def test_hex_round_trip_to_wif(self) -> None:
        result = self.converter.convert(self.sample_hex)
        self.assertTrue(result.valid)
        self.assertEqual(result.source_format, KeyFormat.HEX)
        self.assertEqual(result.network, "mainnet")
        self.assertEqual(result.hex_key, self.sample_hex)
        self.assertTrue(result.wif.startswith("5"))
        self.assertTrue(result.wif_compressed.startswith("K"))

        back = self.converter.convert(result.wif)
        self.assertTrue(back.valid)
        self.assertEqual(back.source_format, KeyFormat.WIF)
        self.assertEqual(back.hex_key, self.sample_hex)
        self.assertFalse(back.compressed)

    def test_batch_scan_reports_invalid_candidates(self) -> None:
        results = self.converter.convert_batch([self.sample_hex, "not-a-key"])
        self.assertEqual(len(results), 2)
        self.assertTrue(results[0].valid)
        self.assertFalse(results[1].valid)
        self.assertEqual(results[1].source_format, KeyFormat.UNKNOWN)

    def test_mnemonic_shape_validation(self) -> None:
        words = "abandon ability able about above absent absorb abstract absurd abuse access accident".split()
        valid, message = self.converter.validate_mnemonic(words)
        self.assertTrue(valid)
        self.assertEqual(message, "ok")
        bad, bad_message = self.converter.validate_mnemonic(words[:5])
        self.assertFalse(bad)
        self.assertIn("12", bad_message)


if __name__ == "__main__":
    unittest.main()
