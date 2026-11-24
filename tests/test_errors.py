import unittest

import oxcrypto
from oxcrypto import InvalidTag


class InvalidTagTests(unittest.TestCase):
    def test_is_value_error(self):
        self.assertTrue(issubclass(InvalidTag, ValueError))
        with self.assertRaises(ValueError):
            raise InvalidTag("tag mismatch")

    def test_public_name(self):
        self.assertIs(oxcrypto.InvalidTag, InvalidTag)
        self.assertEqual(InvalidTag.__module__, "oxcrypto")
        self.assertEqual(InvalidTag.__name__, "InvalidTag")
        self.assertIn("InvalidTag", oxcrypto.__all__)
