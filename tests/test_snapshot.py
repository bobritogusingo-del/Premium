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
    def test_dummy_endpoints_never_accepted(self):
        for addr in ("0.0.0.0", "::", "127.0.0.1", "::1", "localhost"):
            p=profile("🏳️🇩🇪 Германия","one")
            p["outbounds"][0]["settings"]["vnext"][0]["address"]=addr
            with patch.object(update,"get",return_value=json.dumps([p]).encode()):
                with self.assertRaisesRegex(update.Reject,"placeholder or non-routable"):
                    update.source_snapshot("https://example.invalid")
