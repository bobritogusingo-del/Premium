"""Conservative Premium updater; no source data or credentials in logs."""
from __future__ import annotations
import argparse, base64, copy, hashlib, ipaddress, json, os, re, sys, time
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

SOURCES = ("SOURCE_1", "SOURCE_2", "SOURCE_3")
AUTO = "🇪🇺🌐Auto Locate"
MAX_BODY = 16 * 1024 * 1024
class Reject(ValueError): pass

def safe_reason(e):
    allowed = ["unsafe redirect","invalid HTTPS endpoint","response too large","unreachable","nested export too deep","empty response","unknown JSON wrapper","paginated/incomplete export","declared count mismatch","empty list","mixed/unknown list","unknown format","malformed VLESS link","not VLESS","missing VLESS endpoint","invalid endpoint","missing user identifier","profile without VLESS nodes","missing routing outbound","missing routing balancer","missing balancer fallback","empty/unresolved selector","missing chained outbound","missing loopback target","invalid profile name","missing outbounds","invalid outbound tag","duplicate outbound tag","missing technical structure","Auto Locate not first","duplicate profile name","unstable/incomplete snapshot","VLESS link-only export has no full technical profile","duplicate source profile identity","placeholder or non-routable source endpoint","no stable flash","no classification response","invalid source map","invalid map fields","invalid prior count","invalid deletion policy","new name or technical identity conflicts; publication stopped","unmanaged profile lost","main Auto balancer missing","unsupported selector shape","removed node used by auxiliary balancer","removed node used by route","removed node used by chain","new chained node requires mapping","new tag conflicts","explicit output directory required"]
    if isinstance(e, Reject) and str(e) in allowed:
        return str(e)
    if isinstance(e, URLError):
        return "network timeout" if isinstance(e.reason,TimeoutError) else type(e.reason).__name__
    return type(e).__name__

class HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise Reject("unsafe redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()
def get(url, headers=None, data=None, allow_redirect=True):
    p=urlsplit(url)
    if p.scheme!="https" or not p.hostname: raise Reject("invalid HTTPS endpoint")
    class DenyRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs): return None
    client=build_opener(HTTPSRedirect() if allow_redirect else DenyRedirect())
    for attempt in range(3):
        try:
            with client.open(Request(url, data=data, headers=headers or {}),timeout=25) as response:
                raw=response.read(MAX_BODY+1)
                if len(raw)>MAX_BODY: raise Reject("response too large")
                return raw
        except HTTPError as e:
            if e.code not in (502,503,504) or attempt==2: raise
        except (URLError,TimeoutError):
            if attempt==2: raise
        time.sleep(2*(attempt+1))
    raise Reject("unreachable")
def parse_export(raw, depth=0):
    """Recognize JSON profiles, wrappers, base64 and VLESS links. Links are
    recognized but not promoted to full Xray profiles; technical routing
    parameters cannot be inferred safely from a link."""
    if depth>3: raise Reject("nested export too deep")
    text=raw.decode("utf-8-sig").strip()
    if not text: raise Reject("empty response")
    try: doc=json.loads(text)
    except ValueError: doc=None
    if isinstance(doc,dict):
        if isinstance(doc.get("outbounds"), list): doc=[doc]
        else:
            candidates=[doc[k] for k in ("profiles","data","servers","configs","subscriptions") if isinstance(doc.get(k), (dict,list))]
            if len(candidates)!=1: raise Reject("unknown JSON wrapper")
            if doc.get("has_more") or doc.get("hasMore") or doc.get("next") or doc.get("nextPageToken"):
                raise Reject("paginated/incomplete export")
            nested=parse_export(canonical(candidates[0]).encode(),depth+1)
            for k in ("total","total_count","count"):
                if isinstance(doc.get(k),int) and doc[k]!=len(nested): raise Reject("declared count mismatch")
            return nested
    if isinstance(doc,list):
        if not doc: raise Reject("empty list")
        if all(isinstance(p,dict) for p in doc):
            for p in doc: validate_profile(p)
            return doc
        if all(isinstance(p,str) and p.startswith("vless://") for p in doc):
            return [parse_link(p) for p in doc]
        raise Reject("mixed/unknown list")
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    if all(x.startswith("vless://") for x in lines): return [parse_link(p) for p in lines]
    try:
        comp="".join(text.split())
        decoded=base64.b64decode(comp+"="*(-len(comp)%4),altchars=b"-_",validate=True)
    except ValueError:
        raise Reject("unknown format") from None
    return parse_export(decoded,depth+1)
def parse_link(uri):
    p=urlsplit(uri)
    if p.scheme!="vless" or not p.username or not p.hostname or not p.port:
        raise Reject("malformed VLESS link")
    return {"link_only":True,"fingerprint":digest([p.username,p.hostname.lower(),p.port,parse_qs(p.query)])}
def vless_nodes(profile):
    return [o for o in profile.get("outbounds",[]) if o.get("protocol")=="vless"]
def node_id(o):
    # Identifier includes all verified connection settings; ignore the local
    # tag only. No raw UUID, address or credential enters the map.
    if o.get("protocol")!="vless": raise Reject("not VLESS")
    v=o.get("settings",{}).get("vnext")
    if not isinstance(v,list) or not v: raise Reject("missing VLESS endpoint")
    for e in v:
        if not isinstance(e.get("address"),str) or not e["address"] or not isinstance(e.get("port"),int) or not 1<=e["port"]<=65535:
            raise Reject("invalid endpoint")
        if not isinstance(e.get("users"),list) or not e["users"] or not all(isinstance(u.get("id"),str) and u["id"] for u in e["users"]):
            raise Reject("missing user identifier")
    return digest({k:v for k,v in o.items() if k not in {"tag"}})
def profile_id(p):
    ids=sorted({node_id(o) for o in vless_nodes(p)})
    if not ids: raise Reject("profile without VLESS nodes")
    return digest(ids)
def refs(p):
    tags={o.get("tag") for o in p["outbounds"]}
    inbounds={o.get("tag") for o in p.get("inbounds",[])}
    routing=p.get("routing",{})
    balancers={o.get("tag") for o in routing.get("balancers",[])}
    for r in routing.get("rules",[]):
        if "outboundTag" in r and r["outboundTag"] not in tags: raise Reject("missing routing outbound")
        if "balancerTag" in r and r["balancerTag"] not in balancers: raise Reject("missing routing balancer")
    for b in routing.get("balancers",[]):
        if b.get("fallbackTag") and b["fallbackTag"] not in tags: raise Reject("missing balancer fallback")
        selectors=b.get("selector",[])
        if not selectors or not all(any(t.startswith(s) for t in tags) for s in selectors):
            raise Reject("empty/unresolved selector")
    for o in p["outbounds"]:
        refs=[o.get("proxySettings",{}).get("tag"),o.get("streamSettings",{}).get("sockopt",{}).get("dialerProxy")]
        if any(x and x not in tags for x in refs): raise Reject("missing chained outbound")
        if o.get("protocol")=="loopback" and o.get("settings",{}).get("inboundTag") not in inbounds:
            # Some maintained Xray profiles generate loopback inbound tags in
            # route rules; preserve existing chains, do not synthesize them.
            route_in={x for r in routing.get("rules",[]) for x in r.get("inboundTag",[])}
            if o.get("settings",{}).get("inboundTag") not in route_in: raise Reject("missing loopback target")
def validate_profile(p):
    if not isinstance(p,dict) or not isinstance(p.get("remarks"),str) or not p["remarks"].strip():
        raise Reject("invalid profile name")
    if not isinstance(p.get("outbounds"),list) or not p["outbounds"]: raise Reject("missing outbounds")
    if not all(isinstance(o,dict) and isinstance(o.get("tag"),str) and o["tag"] for o in p["outbounds"]):
        raise Reject("invalid outbound tag")
    tags=[o["tag"] for o in p["outbounds"]]
    if len(set(tags))!=len(tags): raise Reject("duplicate outbound tag")
    if not isinstance(p.get("routing"),dict) or not isinstance(p.get("inbounds"),list):
        raise Reject("missing technical structure")
    profile_id(p); refs(p)
def validate_sub(a):
    if not isinstance(a,list) or not a or a[0].get("remarks")!=AUTO: raise Reject("Auto Locate not first")
    names=[p.get("remarks") for p in a]
    if len(names)!=len(set(names)): raise Reject("duplicate profile name")
    for p in a: validate_profile(p)
def source_snapshot(url):
    headers={"User-Agent":"Happ/1.0","Accept":"application/json,text/plain,*/*"}
    a=parse_export(get(url, headers))
    b=parse_export(get(url, headers))
    if digest(a)!=digest(b): raise Reject("unstable/incomplete snapshot")
    if any(p.get("link_only") for p in a): raise Reject("VLESS link-only export has no full technical profile")
    # A placeholder subscription is not a valid complete source snapshot.
    # Do not let a response containing message-only dummy endpoints acquire ownership.
    for p in a:
        for node in vless_nodes(p):
            for entry in node["settings"]["vnext"]:
                host=entry["address"].strip()
                if host.lower() in {"localhost", "localhost."}:
                    raise Reject("placeholder or non-routable source endpoint")
                try: ip=ipaddress.ip_address(host)
                except ValueError: continue
                if ip.is_unspecified or ip.is_loopback:
                    raise Reject("placeholder or non-routable source endpoint")
    # A provider may return repeated byte-equivalent profiles. Collapse only
    # identical complete canonical objects, not distinct routing or names that
    # share the same technical identity; those remain unsafe to assign.
    unique = list({digest(p):p for p in a}.values())
    ids=[profile_id(p) for p in unique]
    if len(ids)!=len(set(ids)): raise Reject("duplicate source profile identity")
    return unique
def clean_new(p):
    p=copy.deepcopy(p)
    if isinstance(p.get("meta"),dict):
        p["meta"].pop("serverDescription",None)
        if not p["meta"]: p.pop("meta")
    return p
# Explicitly supported names. An unknown or ambiguous name is not renamed
# based on guesswork. The Gemini probe/classifier cannot see raw configs.
COUNTRIES={"🇩🇪":"Германия","🇷🇺":"Россия","🇳🇱":"Нидерланды","🇵🇱":"Польша","🇸🇪":"Швеция","🇨🇭":"Швейцария","🇪🇪":"Эстония","🇫🇮":"Финляндия","🇺🇸":"США","🇬🇧":"Великобритания","🇫🇷":"Франция","🇷🇸":"Сербия","🇦🇪":"ОАЭ","🇮🇹":"Италия","🇬🇱":"Гренландия","🇪🇸":"Испания"}
def classify(p, gemini=None):
    name=p["remarks"].strip()
    # User-defined names only; cannot infer owner from country/name.
    for flag,country in COUNTRIES.items():
        if re.fullmatch("🏳️"+flag+r" "+re.escape(country)+r"(?: [1-9][0-9]?)?(?: for Ai)?",name): return name
        if re.fullmatch(flag+r"Vpn "+re.escape(country)+r"(?: [1-9][0-9]?)?(?: for Ai)?",name): return name
    # Only send allowlisted country codes and generic category cues, never
    # raw names or arbitrary text. A proposal must be corroborated by cues.
    if gemini is None: return None
    flags=[flag for flag,country in COUNTRIES.items() if flag in name or re.search(r"\b"+re.escape(country)+r"\b",name,re.I)]
    if len(flags)!=1: return None
    white=bool(re.search(r"whitelist|white list|белый список|обход|🏳",name,re.I))
    vpn=bool(re.search(r"\bvpn\b",name,re.I))
    ai=bool(re.search(r"\b(?:ai|gemini)\b|нейросет",name,re.I))
    if white==vpn: return None
    proposal=gemini({"country":flags[0],"whitelist":white,"vpn":vpn,"ai":ai})
    if not isinstance(proposal,dict) or set(proposal)!={"country","category","ai"}:return None
    category="whitelist" if white else "vpn"
    if proposal!={"country":flags[0],"category":category,"ai":ai}: return None
    flag=flags[0]; country=COUNTRIES[flag]
    return ("🏳️"+flag+" "+country if white else flag+"Vpn "+country)+(" for Ai" if ai else "")

class Gemini:
    def __init__(self,key):
        self.key=key; self.model=None; self.remaining=8; self.failed=False
    def __call__(self,cues):
        if self.failed or self.remaining<=0 or not self.key:return None
        self.remaining-=1
        try:
            root="https://generativelanguage.googleapis.com/v1beta/"
            headers={"x-goog-api-key":self.key,"Content-Type":"application/json"}
            if self.model is None:
                models=json.loads(get(root+"models?pageSize=100",headers,allow_redirect=False))
                candidates=[m["name"] for m in models.get("models",[]) if re.fullmatch(r"models/gemini-[0-9]+(?:\.[0-9]+)?-flash(?:-lite)?",m.get("name","")) and "generateContent" in m.get("supportedGenerationMethods",[])]
                if not candidates: raise Reject("no stable flash")
                # The read-only synthetic test validated this stable model.
                verified="models/gemini-3.5-flash-lite"
                if verified not in candidates: raise Reject("no stable flash")
                self.model=verified
            text="Classify only these prevalidated generic cues as JSON with keys country, category (whitelist or vpn), ai (boolean). Do not invent values. "+canonical(cues)
            payload={"contents":[{"parts":[{"text":text}]}],"generationConfig":{"responseMimeType":"application/json","maxOutputTokens":128}}
            out=json.loads(get(root+self.model+":generateContent",headers,canonical(payload).encode(),False))
            for part in out["candidates"][0]["content"]["parts"]:
                if part.get("text") and not part.get("thought"): return json.loads(part["text"])
            raise Reject("no classification response")
        except Exception:
            self.failed=True
            return None

def empty_map():
    return {"version":1,"sources":{k:{"owned":[],"last_count":None,"deletion_enabled":False} for k in SOURCES}}
def validate_map(m):
    if m.get("version")!=1 or set(m.get("sources",{}))!=set(SOURCES): raise Reject("invalid source map")
    for s in m["sources"].values():
        if set(s)!={"owned","last_count","deletion_enabled"} or not isinstance(s["owned"],list) or not all(isinstance(x,str) and re.fullmatch("[0-9a-f]{64}",x) for x in s["owned"]):
            raise Reject("invalid map fields")
        if s["last_count"] is not None and (not isinstance(s["last_count"],int) or s["last_count"]<1): raise Reject("invalid prior count")
        if not isinstance(s["deletion_enabled"],bool): raise Reject("invalid deletion policy")
def plan(original, oldmap, snapshots, gemini=None):
    validate_map(oldmap); validate_sub(original)
    m=copy.deepcopy(oldmap); result=copy.deepcopy(original)
    existing={}
    for p in original[1:]: existing.setdefault(profile_id(p),[]).append(p)
    owners={src:set(oldmap["sources"][src]["owned"]) for src in SOURCES}
    all_current_node_ids={node_id(o) for p in original[1:] for o in vless_nodes(p)}
    reports={}
    additions={}; replacements={}; removed=set()
    for src in SOURCES:
        state=m["sources"][src]; data=snapshots.get(src)
        if data is None: reports[src]="unavailable: preserve"; continue
        records={profile_id(p):p for p in data}
        if len(records)!=len(data) or not records: reports[src]="invalid: preserve"; continue
        prior=state["last_count"]
        if prior is not None and len(records)<prior:
            reports[src]="source count reduced: preserve"; continue
        matches={k for k in records if len(existing.get(k,[]))==1}
        # Ambiguous profile identity or partial node overlap is deliberately
        # preserved. It cannot certify complete source ownership.
        ambiguous={k for k,p in records.items() if len(existing.get(k,[]))>1 or
                   (k not in existing and any(node_id(o) in all_current_node_ids for o in vless_nodes(p)))}
        owned=set(state["owned"])
        unresolved=[]
        staged_additions={}
        for k,p in records.items():
            if k in matches:
                owned.add(k)
                # Same full technical identity: preserve actual stored profile.
                continue
            if k in ambiguous or k in existing: unresolved.append(k); continue
            name=classify(p,gemini)
            if name is None: unresolved.append(k); continue
            new=clean_new(p)
            new["remarks"]=name
            staged_additions[k]=new
        # First safe pass bootstraps ownership only; cannot delete or add.
        if prior is None:
            state["owned"]=sorted(owned); state["last_count"]=len(records)
            reports[src]=f"bootstrap={len(matches)}, unresolved={len(unresolved)}; Sub unchanged"
            continue
        # Until independently validated, do not publish additions/deletions.
        if not state["deletion_enabled"]:
            state["owned"]=sorted(owned); state["last_count"]=max(prior,len(records))
            reports[src]=f"matched={len(matches)}, new={len(staged_additions)}, unresolved={len(unresolved)}; awaiting completeness verification"
            continue
        if unresolved: reports[src]="ambiguous: preserve"; continue
        stale=owned-set(records)
        # Shared ownership must survive; a failed/unknown source keeps ownership.
        for k in stale:
            if not any(k in owners[o] or k in {profile_id(p) for p in (snapshots.get(o) or [])}
                       for o in SOURCES if o!=src):
                if len(existing.get(k,[]))==1: removed.add(k)
        additions.update(staged_additions)
        state["owned"]=sorted((owned&set(records))|set(staged_additions))
        state["last_count"]=len(records)
        reports[src]=f"matched={len(matches)}, new={len(staged_additions)}, stale={len(stale)}"
    # If two sources share a staged addition, retain one. Never overwrite
    # existing unrelated profile names or silently deduplicate baseline profiles.
    result=[p for p in result if p.get("remarks")==AUTO or profile_id(p) not in removed]
    name_set={p["remarks"] for p in result}
    added_nodes={node_id(o) for p in result[1:] for o in vless_nodes(p)}
    for k,p in additions.items():
        if p["remarks"] in name_set or any(node_id(o) in added_nodes for o in vless_nodes(p)):
            raise Reject("new name or technical identity conflicts; publication stopped")
        name_set.add(p["remarks"]); added_nodes.update(node_id(o) for o in vless_nodes(p))
        if p["remarks"].startswith("🏳️"):
            # Place new whitelist within whitelist block (before ordinary VPN).
            insert=next((i for i,x in enumerate(result[1:],1) if not x["remarks"].startswith("🏳️")),len(result))
            result.insert(insert,p)
        else:
            result.append(p)
    if removed or additions:
        result[0]=update_auto(original,result,removed)
    validate_sub(result)
    # Exact retained unmanaged profiles are never rewritten.
    old_unmanaged=[p for p in original[1:] if profile_id(p) not in removed]
    new_digests={digest(p) for p in result}
    if not all(digest(p) in new_digests for p in old_unmanaged): raise Reject("unmanaged profile lost")
    return result,m,reports

def update_auto(original,result,removed):
    auto=copy.deepcopy(original[0]); auto_nodes={node_id(o):o for o in vless_nodes(auto)}
    bal=next((b for b in auto["routing"].get("balancers",[]) if b.get("tag")=="AUTO"),None)
    if bal is None: raise Reject("main Auto balancer missing")
    if not all(any(o["tag"]==x for o in auto["outbounds"]) for x in bal["selector"]): raise Reject("unsupported selector shape")
    previously={node_id(o) for p in original[1:] if p["remarks"].startswith("🏳️") and "Россия" not in p["remarks"] for o in vless_nodes(p)}
    wanted={node_id(o):o for p in result[1:] if p["remarks"].startswith("🏳️") and "Россия" not in p["remarks"] for o in vless_nodes(p)}
    # Retain technical chain/fallback nodes even if not selected by AUTO.
    deleted_nodes=previously-set(wanted)
    removed_tags={o["tag"] for k,o in auto_nodes.items() if k in deleted_nodes and o["tag"] in bal["selector"]}
    # A primary node referenced by any non-AUTO routing component cannot be
    # removed without a verified chain rewrite.
    for b in auto["routing"].get("balancers",[]):
        if b is bal: continue
        if b.get("fallbackTag") in removed_tags or any(any(t.startswith(s) for t in removed_tags) for s in b.get("selector",[])):
            raise Reject("removed node used by auxiliary balancer")
    if any(r.get("outboundTag") in removed_tags for r in auto["routing"].get("rules",[])):
        raise Reject("removed node used by route")
    for o in auto["outbounds"]:
        if o.get("tag") in removed_tags: continue
        if o.get("proxySettings",{}).get("tag") in removed_tags or o.get("streamSettings",{}).get("sockopt",{}).get("dialerProxy") in removed_tags:
            raise Reject("removed node used by chain")
    auto["outbounds"]=[o for o in auto["outbounds"] if o["tag"] not in removed_tags]
    bal["selector"]=[s for s in bal["selector"] if s not in removed_tags]
    tags={o["tag"] for o in auto["outbounds"]}
    for nid,o in wanted.items():
        if nid in auto_nodes or nid in previously: continue
        # No guessing of dependency/chain tags.
        if o.get("proxySettings",{}).get("tag") or o.get("streamSettings",{}).get("sockopt",{}).get("dialerProxy"):
            raise Reject("new chained node requires mapping")
        new=copy.deepcopy(o); tag="premium-"+nid[:24]
        if tag in tags or any(tag.startswith(t) for t in tags): raise Reject("new tag conflicts")
        new["tag"]=tag; tags.add(tag)
        auto["outbounds"].insert(len(auto["outbounds"]),new); bal["selector"].append(tag)
    refs(auto)
    return auto
def main(argv=None):
    parser=argparse.ArgumentParser()
    parser.add_argument("--sub",type=Path,default=Path("Sub"))
    parser.add_argument("--map",type=Path,default=Path("source-map.json"))
    parser.add_argument("--dry-run",action="store_true")
    parser.add_argument("--output-dir",type=Path)
    args=parser.parse_args(argv)
    try:
        current=json.loads(args.sub.read_text(encoding="utf-8"))
        state=json.loads(args.map.read_text()) if args.map.exists() else empty_map()
        snapshots={}
        for src in SOURCES:
            if not os.getenv(src):
                print(f"{src}: missing; preserve"); continue
            try: snapshots[src]=source_snapshot(os.environ[src])
            except HTTPError as e: print(f"{src}: HTTP {e.code}; preserve")
            except Exception as e: print(f"{src}: {safe_reason(e)}; preserve")
        result,newmap,reports=plan(current,state,snapshots,Gemini(os.getenv("GEMINI_API_KEY","")))
        for src,report in reports.items(): print(src+": "+report)
        print(f"profiles before={len(current)}, after={len(result)}; changed={result!=current}")
        if args.dry_run:
            print("Dry-run: no files written")
        elif args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            out=args.output_dir
            # Preserve exact Sub bytes on map-only updates.
            (out/"Sub").write_bytes(args.sub.read_bytes() if result==current else (json.dumps(result,ensure_ascii=False,indent=2)+"\n").encode())
            (out/"source-map.json").write_text(json.dumps(newmap,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        else: raise Reject("explicit output directory required")
        return 0 if len(snapshots)==len(SOURCES) else 2
    except Exception as e:
        print(f"Validation stopped publication: {safe_reason(e)}",file=sys.stderr)
        return 1
if __name__=="__main__": raise SystemExit(main())
