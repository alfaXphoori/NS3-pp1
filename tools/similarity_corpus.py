#!/usr/bin/env python3
"""
similarity_corpus.py - สร้าง corpus เอกสารสาธารณะสำหรับตรวจ similarity ของ papers/paper1/

ทำไมต้องมีสคริปต์นี้:
  iThenticate/Turnitin ต้องใช้บัญชีของสถาบัน และการวาง manuscript ที่ยังไม่ตีพิมพ์ลงเว็บ
  ตรวจฟรีเสี่ยงที่ข้อความจะถูกเก็บไว้ สคริปต์นี้จึงดึง "เอกสารสาธารณะ" มาเทียบในเครื่องแทน
  ข้อความของ manuscript ไม่ถูกส่งออกไปที่ใดเลย ดึงเฉพาะ metadata และ PDF แบบ open access

สองโหมด:
  1) สร้างใหม่ (ค่าเริ่มต้น): อ้างอิงทุกรายการใน papers/paper1/refs.bib (ตาม DOI) + ผลค้นหา OpenAlex
     ของคำค้นในหัวข้อเดียวกัน 10 คำ แล้วเขียน manifest ที่บันทึก ID, URL ของ PDF และ
     sha256 ของข้อความทุกชิ้น ผลค้นหาของ OpenAlex เปลี่ยนไปตามเวลา โหมดนี้จึงไม่ deterministic
  2) --from-manifest: ดึงเอกสารชุดเดิมทุกชิ้นตาม manifest ที่ commit ไว้ แล้วเทียบ sha256
     ทีละชิ้น รายงานชิ้นที่หายหรือเนื้อหาเปลี่ยน โหมดนี้คือวิธีทำซ้ำผลที่บันทึกไว้

ไม่ commit ตัวข้อความ (ติดลิขสิทธิ์ของสำนักพิมพ์) commit เฉพาะ manifest

ใช้งาน (จาก root ของคลัง บนเครื่อง host ต้องมี pymupdf):
    python tools/similarity_corpus.py --from-manifest results/p1/similarity_manifest.json
    python tools/similarity_check.py 8
"""
import argparse
import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = {"User-Agent": "Mozilla/5.0 (similarity-check)"}
QUERIES = [
    "DDoS detection machine learning flash crowd",
    "adversarial evasion network intrusion detection system",
    "closed-loop intrusion detection mitigation simulation",
    "aggregate per-flow DDoS detection granularity",
    "collateral damage DDoS mitigation legitimate traffic",
    "ns-3 intrusion detection machine learning",
    "random forest DDoS detection feature importance packet rate",
    "adaptive mitigation feedback rate limiting DDoS",
    "flash crowd versus DDoS discrimination",
    "two-level DDoS detection",
]


def fetch_bytes(url, tries=3):
    """ลองซ้ำเพราะการดาวน์โหลดล้มชั่วคราวจะทำให้ hash ไม่ตรงทั้งที่เอกสารไม่ได้เปลี่ยน"""
    for i in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=40).read()
        except Exception:
            if i == tries - 1:
                raise
            __import__("time").sleep(2 * (i + 1))


def get_json(url):
    return json.loads(fetch_bytes(url))


def words(t):
    """การ normalize เดียวกับที่ similarity_check.py ใช้ - hash จึงวัดสิ่งที่ถูกเทียบจริง"""
    t = unicodedata.normalize("NFKC", t or "").lower()
    t = re.sub(r"-\s*\n\s*", "", t)
    return re.findall(r"[a-z0-9]+", t)


def digest(t):
    return hashlib.sha256(" ".join(words(t)).encode()).hexdigest()


def abstract(w):
    ii = w.get("abstract_inverted_index") or {}
    return " ".join(k for _, k in sorted((p, k) for k, v in ii.items() for p in v))


def pdf_urls(w):
    urls = []
    for loc in [w.get("best_oa_location")] + (w.get("locations") or []):
        if loc and loc.get("pdf_url"):
            urls.append(loc["pdf_url"])
    for loc in w.get("locations") or []:
        m = re.search(r"arxiv\.org/abs/([\w.\-/]+)", (loc or {}).get("landing_page_url") or "")
        if m:
            urls.append(f"https://arxiv.org/pdf/{m.group(1)}")
    return list(dict.fromkeys(urls))


def pdf_text(url):
    import pymupdf
    data = fetch_bytes(url)
    if data[:4] != b"%PDF" or len(data) > 25_000_000:
        return ""
    return " ".join(p.get_text() for p in pymupdf.open(stream=data, filetype="pdf"))


def fetch_fresh(w):
    rec = {"id": w["id"], "doi": w.get("doi"), "title": w.get("title"),
           "abstract": abstract(w), "full": "", "pdf_url": None}
    for u in pdf_urls(w)[:2]:
        try:
            rec["full"] = pdf_text(u)
            if rec["full"]:
                rec["pdf_url"] = u
                break
        except Exception:
            continue
    return rec


def fetch_from_manifest(m):
    rec = {"id": m["id"], "doi": m.get("doi"), "title": m.get("title"),
           "abstract": "", "full": "", "pdf_url": m.get("pdf_url")}
    if m.get("abstract_sha256"):
        try:
            rec["abstract"] = abstract(get_json("https://api.openalex.org/works/" + m["id"].rsplit("/", 1)[-1]))
        except Exception:
            pass
    if m.get("pdf_url"):
        try:
            rec["full"] = pdf_text(m["pdf_url"])
        except Exception:
            pass
    return rec


def main():
    ap = argparse.ArgumentParser(description="สร้าง corpus สำหรับตรวจ similarity")
    ap.add_argument("--out", default="results/p1/similarity", help="โฟลเดอร์ผลลัพธ์ (ไม่ commit)")
    ap.add_argument("--from-manifest", help="ดึงเอกสารชุดเดิมตาม manifest แล้วตรวจ sha256")
    ap.add_argument("--write-manifest", default="results/p1/similarity_manifest.json",
                    help="โหมดสร้างใหม่: ที่เขียน manifest")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    if args.from_manifest:
        manifest = json.load(open(args.from_manifest, encoding="utf-8"))
        with ThreadPoolExecutor(12) as ex:
            recs = list(ex.map(fetch_from_manifest, manifest["documents"]))
        changed = 0
        for m, r in zip(manifest["documents"], recs):
            for part in ("abstract", "full"):
                want = m.get(part + "_sha256")
                if want and digest(r[part]) != want:
                    changed += 1
                    print(f"[corpus] {part} differs from the manifest: {m.get('doi') or m['id']}")
        print(f"[corpus] {len(recs)} documents from the manifest; {changed} parts differ")
    else:
        bib = open("papers/paper1/refs.bib", encoding="utf-8").read()
        works = {}
        for doi in re.findall(r"doi=\{([^}]+)\}", bib):
            try:
                w = get_json("https://api.openalex.org/works/doi:" + urllib.parse.quote(doi))
                works[w["id"]] = w
            except Exception as e:
                print("[corpus] reference not found:", doi, e, file=sys.stderr)
        for q in QUERIES:
            for page in (1, 2):
                try:
                    r = get_json("https://api.openalex.org/works?" + urllib.parse.urlencode(
                        {"search": q, "per-page": 50, "page": page,
                         "filter": "from_publication_date:2010-01-01"}))
                    for w in r["results"]:
                        works[w["id"]] = w
                except Exception as e:
                    print("[corpus] query failed:", q, e, file=sys.stderr)
        with ThreadPoolExecutor(12) as ex:
            recs = list(ex.map(fetch_fresh, works.values()))
        recs.sort(key=lambda r: r["id"])
        manifest = {
            "built": __import__("datetime").date.today().isoformat(),
            "queries": QUERIES,
            "documents": [{"id": r["id"], "doi": r["doi"], "title": r["title"],
                           "pdf_url": r["pdf_url"],
                           "abstract_sha256": digest(r["abstract"]) if r["abstract"] else None,
                           "full_sha256": digest(r["full"]) if r["full"] else None}
                          for r in recs],
        }
        with open(args.write_manifest, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=1, ensure_ascii=False)
        print(f"[corpus] manifest written: {args.write_manifest}")

    with open(os.path.join(args.out, "corpus.jsonl"), "w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[corpus] {len(recs)} documents, {sum(bool(r['abstract']) for r in recs)} with abstract, "
          f"{sum(bool(r['full']) for r in recs)} with full text -> {args.out}/corpus.jsonl")


if __name__ == "__main__":
    main()
