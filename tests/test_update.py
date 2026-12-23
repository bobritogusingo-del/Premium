import copy,json,unittest,base64
import update
def node(token,tag="n"):
    return {"tag":tag,"protocol":"vless","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":token}]}]},"streamSettings":{"network":"tcp"}}
def profile(name,token):
    return {"remarks":name,"inbounds":[],"outbounds":[node(token)],"routing":{"rules":[]}}
def initial():
    a=profile(update.AUTO,"one")
    a["routing"]["balancers"]=[{"tag":"AUTO","selector":["n"]}]
    return [a,profile("🏳️🇩🇪 Германия","one"),profile("🇫🇷Vpn Франция","two")]
class Test(unittest.TestCase):
    def test_bootstrap(self):
        a=initial()
        out,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1]]})
        self.assertEqual(out,a);self.assertEqual(m["sources"]["SOURCE_1"]["owned"],[update.profile_id(a[1])])
    def test_unavailable_and_empty(self):
        a=initial(); m=update.empty_map()
        before,m,_=update.plan(a,m,{"SOURCE_1":[a[1]]})
        m["sources"]["SOURCE_1"]["deletion_enabled"]=True
        self.assertEqual(update.plan(a,m,{})[0],a)
        self.assertEqual(update.plan(a,m,{"SOURCE_1":[]})[0],a)
    def test_duplicate(self):
        a=initial()
        out,m,r=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1],a[1]]})
        self.assertEqual(out,a);self.assertIn("invalid",r["SOURCE_1"])
    def test_repeat(self):
        a=initial(); out,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1]]})
        self.assertEqual(update.plan(out,m,{"SOURCE_1":[a[1]]})[:2],(out,m))
    def test_shared(self):
        a=initial()
        _,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1]],"SOURCE_2":[a[1]]})
        m["sources"]["SOURCE_1"]["deletion_enabled"]=True
        fresh=profile("🏳️🇳🇱 Нидерланды","three")
        out,_,_=update.plan(a,m,{"SOURCE_1":[fresh]})
        self.assertIn(a[1],out); self.assertIn(fresh,out); self.assertIn(a[2],out)
    def test_replace(self):
        a=initial(); _,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1]]})
        m["sources"]["SOURCE_1"]["deletion_enabled"]=True
        fresh=profile("🏳️🇳🇱 Нидерланды","three")
        out,_,_=update.plan(a,m,{"SOURCE_1":[fresh]})
        self.assertNotIn(a[1],out); self.assertIn(fresh,out); self.assertIn(a[2],out)
        self.assertEqual(len(update.vless_nodes(out[0])),1)
    def test_ambiguous_stays(self):
        a=initial(); _,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1]]})
        m["sources"]["SOURCE_1"]["deletion_enabled"]=True
        fresh=profile("Ambiguous", "three")
        out,_,_=update.plan(a,m,{"SOURCE_1":[fresh]},lambda _: (_ for _ in ()).throw(RuntimeError()))
        self.assertEqual(a,out)
    def test_classification_security(self):
        p=profile("🇩🇪 white list hidden https://example.invalid/token", "one")
        sent=[]
        def classify(cues):
            sent.append(cues);return {"country":"🇩🇪","category":"whitelist","ai":False}
        self.assertEqual(update.classify(p,classify),"🏳️🇩🇪 Германия")
        self.assertEqual(sent,[{"country":"🇩🇪","whitelist":True,"vpn":False,"ai":False}])
        self.assertIsNone(update.classify(p,lambda _:{"country":"🇷🇺","category":"whitelist","ai":False}))
    def test_bad_export(self):
        for raw in [b"",b"[]",b"<html>",b'{"data":[],"total":3}']:
            with self.assertRaises((ValueError,UnicodeError)):update.parse_export(raw)
        self.assertEqual(update.parse_export(base64.b64encode(json.dumps([initial()[1]]).encode())),[initial()[1]])
        self.assertTrue(update.parse_export(b"vless://fake@example.invalid:443#fake")[0]["link_only"])
    def test_count_reduction(self):
        a=initial(); _,m,_=update.plan(a,update.empty_map(),{"SOURCE_1":[a[1],a[2]]})
        m["sources"]["SOURCE_1"]["deletion_enabled"]=True
        self.assertEqual(update.plan(a,m,{"SOURCE_1":[a[2]]})[0],a)
if __name__=="__main__":unittest.main()
