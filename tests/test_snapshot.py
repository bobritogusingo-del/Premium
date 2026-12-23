import json,unittest
from unittest.mock import patch
from test_update import profile
import update
class SourceSnapshot(unittest.TestCase):
    def test_exact_duplicate_collapsed(self):
        p=profile("🏳️🇩🇪 Германия","one")
        with patch.object(update,"get",return_value=json.dumps([p,p]).encode()):
            self.assertEqual(update.source_snapshot("https://example.invalid"),[p])
    def test_distinct_profiles_same_identity_preserved(self):
        p=profile("🏳️🇩🇪 Германия","one"); q=profile("🏳️🇩🇪 Германия 2","one")
        with patch.object(update,"get",return_value=json.dumps([p,q]).encode()):
            with self.assertRaisesRegex(update.Reject,"duplicate source profile identity"):
                update.source_snapshot("https://example.invalid")
