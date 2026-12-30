import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import message  # noqa: E402


class MessageTests(unittest.TestCase):
    def test_flags_machine_wording(self):
        found = message.check("I hope this email finds you well.\nWe built a **robust** fix \u2014 done \u2705")
        self.assertEqual({n for n, _ in found}, {1, 2})
        self.assertEqual(len(found), 5)

    def test_plain_messages_pass(self):
        for text in ("Hi Rahim, login is fixed. The button is still pending, I will update you tomorrow.",
                     "ভাই, লগইন ঠিক হয়েছে। বাটনের কাজটা এখনো বাকি।"):
            self.assertEqual(message.check(text), [], text)


if __name__ == "__main__":
    unittest.main()
