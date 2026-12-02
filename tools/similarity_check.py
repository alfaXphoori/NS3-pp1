#!/usr/bin/env python3
"""
similarity_check.py - เทียบ manuscript (papers/paper1/sections/*.tex) กับ corpus ที่
tools/similarity_corpus.py สร้างไว้ แล้วรายงานช่วงข้อความที่ตรงกันตั้งแต่ N คำติดกันขึ้นไป

เทียบเนื้อหา caption และตาราง ไม่รวม bibliography (ชื่อเรื่องที่อ้างย่อมตรงกับต้นฉบับ)
similarity index = สัดส่วนคำของ manuscript ที่อยู่ในช่วงที่ตรงกับแหล่งใดแหล่งหนึ่ง

ผลบันทึกที่ 2026-10-08 (manuscript ที่ commit 4ea9e84, N = 8, corpus ตาม
results/p1/similarity_manifest.json): 8,699 คำ, similarity index 0.22%, ทุกช่วงเป็นประโยค
สำเร็จรูป ("the rest of the paper is organized as follows")

ใช้งาน (จาก root ของคลัง):
    python tools/similarity_check.py 8
    python tools/similarity_check.py 8 --corpus results/p1/similarity/corpus.jsonl
"""
import argparse
import glob
import json
import os
import re
import subprocess
import unicodedata


def tex_to_text(t):
    t = re.sub(r"(?<!\\)%.*", " ", t)
    t = re.sub(r"\\(cite|ref|label|includegraphics)(\[[^\]]*\])?\{[^}]*\}", " ", t)
    t = re.sub(r"\$[^$]*\$", " ", t)
    t = re.sub(r"\\[a-zA-Z]+\*?", " ", t)
    return t


def words(t):
    """ต้องตรงกับ words() ใน similarity_corpus.py ทุกตัวอักษร"""
    t = unicodedata.normalize("NFKC", t or "").lower()
    t = re.sub(r"-\s*\n\s*", "", t)
    return re.findall(r"[a-z0-9]+", t)


def main():
    ap = argparse.ArgumentParser(description="ตรวจ similarity ของ manuscript กับ corpus")
    ap.add_argument("n", nargs="?", type=int, default=8, help="จำนวนคำติดกันขั้นต่ำ (ค่าเริ่มต้น 8)")
    ap.add_argument("--corpus", default="results/p1/similarity/corpus.jsonl")
    ap.add_argument("--report", default="results/p1/similarity/report.json")
    args = ap.parse_args()
    N = args.n

    paper = []
    for f in sorted(glob.glob("papers/paper1/sections/*.tex")):
        paper += words(tex_to_text(open(f, encoding="utf-8").read()))
    grams = {}
    for i in range(len(paper) - N + 1):
        grams.setdefault(tuple(paper[i:i + N]), []).append(i)

    covered, hits, ndocs = set(), [], 0
    for line in open(args.corpus, encoding="utf-8"):
        r = json.loads(line)
        ndocs += 1
        src = words((r.get("abstract") or "") + " " + (r.get("full") or ""))
        sg = set(tuple(src[i:i + N]) for i in range(len(src) - N + 1))
        pos = sorted(i for g in sg if g in grams for i in grams[g])
        if not pos:
            continue
        spans, s, e = [], pos[0], pos[0] + N
        for p in pos[1:]:
            if p <= e:
                e = max(e, p + N)
            else:
                spans.append((s, e)); s, e = p, p + N
        spans.append((s, e))
        for a, b in spans:
            covered.update(range(a, b))
        hits.append({"words": sum(b - a for a, b in spans), "title": r.get("title"),
                     "doi": r.get("doi"), "full_text": bool(r.get("full")),
                     "spans": [" ".join(paper[a:b]) for a, b in spans]})

    hits.sort(key=lambda h: -h["words"])
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "papers/paper1/sections"],
                                capture_output=True, text=True).stdout.strip())
    index = 100 * len(covered) / len(paper)
    report = {"commit": commit + ("+uncommitted" if dirty else ""), "n": N, "corpus_documents": ndocs,
              "manuscript_words": len(paper), "similarity_index_percent": round(index, 2),
              "sources_with_match": len(hits), "matches": hits}
    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    json.dump(report, open(args.report, "w", encoding="utf-8"), indent=1, ensure_ascii=False)

    print(f"manuscript {report['commit']}: {len(paper)} words; corpus {ndocs} documents; N = {N}")
    print(f"similarity index (words in any match of >= {N} words): {index:.2f}%")
    print(f"sources with any match: {len(hits)}")
    for h in hits[:25]:
        print(f"\n[{h['words']} words] {h['title']} ({h['doi']}) {'[full text]' if h['full_text'] else '[abstract]'}")
        for sp in h["spans"][:6]:
            print("   -", sp)
    print(f"\nreport: {args.report}")


if __name__ == "__main__":
    main()
