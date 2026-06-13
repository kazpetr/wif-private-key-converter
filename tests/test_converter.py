import unittest

from app.converter import KeyConverter, KeyFormat


class KeyConverterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.converter = KeyConverter()
        self.sample_hex = "01" * 32

    def test_hex_round_trip_to_wif(self) -> None:
        result = self.converter.convert(self.sample_hex)
        self.assertTrue(result.valid)
