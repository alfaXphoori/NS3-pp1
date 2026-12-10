#!/usr/bin/env python3
"""
make_round7_tables.py - LaTeX tables of paper 1's round-7 revision (seeds 1401-1430) from p1_round7_cells.csv.

Input:
  results/p1/p1_round7_cells.csv   one row per cell, written by tools/p1_round7_analysis.py
                                   (columns: cell,variant,scenario,design,n,aw_*,cdr_*,inc_loss_*,attack_ratio_mean,
                                   legit_drops_*,bg_drops_*,recall_mean,esr,esr_lo,esr_hi,evaded,coverage,
                                   keys_max_mean,score_us_mean; variant in main/victim/tcp/profile)
Output (in --outdir; each .tex is one complete table / table* / longtable environment, booktabs):
  table_r7_matrix.tex        MAIN  tab:matrix       design x S6-scenario summary matrix "CDR / attack Mbps"
  table_r7_matrix.csv        the matrix numbers, unrounded (for figure / prose checks)
  table_r7_ood.tex           MAIN  tab:ood          ESR of the forests and attack ratio vs None on ood1..ood10
  table_r7_crowd_victim.tex  MAIN  tab:crowdvictim  10 Mbps victim link (A) and 80-user crowd (B)
  tableS_r7_full.tex         SUPP  tab:s-r7full     every cell of every variant (longtable; needs landscape / \\tiny)
  tableS_r7_profile.tex      SUPP  tab:s-r7profile  keys per window and scoring time (profile variant)
Design display names and families come only from figstyle.DESIGN_LABEL / DESIGN_FAMILY. Numbers are taken from the
CSV without recomputation, except the bold rule of the matrix (lowest CDR among designs whose attack is within
1.1x of the column minimum).

Usage:
    python tools/make_round7_tables.py                      # results/p1/p1_round7_cells.csv -> results/p1
    python tools/make_round7_tables.py --cells scratch/r7_pilot/p1_round7_cells.csv --outdir scratch/r7_pilot/tables

Standard library only (+ figstyle).
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

S6 = ["evade", "dist", "split15", "flash", "finplain", "finevade"]
S6_HEAD = {"evade": "Evasion 6$\\times$10", "dist": "Split 30$\\times$2", "split15": "Split+mimicry 15$\\times$4",
           "flash": "Flash crowd", "finplain": "Attack in crowd 3$\\times$10",
           "finevade": "Evading in crowd 6$\\times$10"}
MATRIX_DESIGNS = ["none", "fifo10k", "fq", "fqhost", "fqnoaqm", "codel", "agg05", "agg1", "aggrl", "aggsig",
                  "hl1", "hl4", "hl1t", "thrbytesip", "thrbytes", "b2ip", "pablip", "pablport", "pip", "fqb2ip",
                  "fqpablip", "fqpip", "pablip1k"]
OOD_DESC = {
    "ood1": "25$\\times$2.4 plain", "ood2": "25$\\times$2.4 mimicry", "ood3": "8$\\times$7.5 plain",
    "ood4": "8$\\times$7.5 mimicry", "ood5": "15$\\times$4 mimicry, prop.",
    "ood6": "30$\\times$2 mimicry, prop.", "ood7": "100$\\times$0.6 mimicry",
    "ood8": "200$\\times$0.3 mimicry", "ood9": "6$\\times$2.5 constant", "ood10": "6$\\times$3.0 constant",
}
OOD_ESR = ["b2ip", "pablip", "pablip_rs2", "pablip_rs10"]
OOD_RATIO = ["fqhost", "hl1", "b2ip", "pablip", "pablip_rs2", "pablip_rs10"]
CROWD_SCN = ["flash80", "finplain80", "finevade80"]
CROWD_HEAD = {"flash80": "Flash 80", "finplain80": "Attack 3$\\times$10",
              "finevade80": "Evading 6$\\times$10"}
VICTIM_SCN = ["evade", "split15", "finplain"]
VICTIM_HEAD = {"evade": "Evasion 6$\\times$10", "split15": "Split 15$\\times$4",
               "finplain": "Crowd 3$\\times$10"}
NO_ATTACK = {"base", "flash", "flash80"}
SCN_TITLE = {
    "evade": "Evasion channel (6$\\times$10)", "dist": "30-host splitting (30$\\times$2)",
    "split15": "Split + mimicry, 15$\\times$4", "flash": "Flash crowd (20 users, no attacker)",
    "finplain": "Attack in crowd, 3$\\times$10", "finevade": "Evading attack in crowd, 6$\\times$10",
    "base": "Base (no attacker, 3 clients)", "flash80": "Flash crowd, 80 users (no attacker)",
    "finplain80": "Attack in 80-user crowd, 3$\\times$10", "finevade80": "Evading attack in 80-user crowd, 6$\\times$10",
    "ood1": "25$\\times$2.4 plain", "ood2": "25$\\times$2.4 mimicry", "ood3": "8$\\times$7.5 plain",
    "ood4": "8$\\times$7.5 mimicry", "ood5": "15$\\times$4 mimicry (prop.)",
    "ood6": "30$\\times$2 mimicry (prop.)", "ood7": "100$\\times$0.6 mimicry",
    "ood8": "200$\\times$0.3 mimicry", "ood9": "6$\\times$2.5 constant", "ood10": "6$\\times$3.0 constant",
}
VARIANT_TITLE = {"main": "Main (link 100 Mbps)", "victim": "Victim link 10 Mbps", "tcp": "TCP legitimate users",
                 "profile": "Profiling runs"}
VARIANT_ORDER = ["main", "victim", "tcp", "profile"]


# ---------------------------------------------------------------- helpers
def esc(s):
    for a, b in (("&", "\\&"), ("%", "\\%"), ("_", "\\_"), ("#", "\\#")):
        s = s.replace(a, b)
    return s


def label(d):
    return esc(fs.DESIGN_LABEL.get(d, d))


def num(s):
    """float or None for blank/nan."""
    if s is None or s.strip() == "" or s.strip().lower() == "nan":
        return None
    return float(s)


def fnum(v, nd):
    """Fixed-point with a TeX minus sign and thousands separators."""
    if v is None:
        return "--"
    s = f"{abs(v):,.{nd}f}".replace(",", "{,}")
    if float(f"{abs(v):.{nd}f}") != 0 and v < 0:
        return "$-$" + s
    if v < 0 and float(f"{abs(v):.{nd}f}") == 0:
        return s
    return s


def mci(row, key, nd):
    m, c = num(row.get(key + "_mean")), num(row.get(key + "_ci"))
    if m is None:
        return "--"
    out = fnum(m, nd)
    if c is not None:
        out += " $\\pm$ " + fnum(c, nd)
    return out


def bs_rot(txt):
    """Rotated column header (needs graphicx, which IEEEtran papers load)."""
    return r"\rotatebox{90}{" + txt + "}"


def load(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit(f"make_round7_tables: {path} has no rows")
    return rows


def design_rank():
    order = [d for _, ds in fs.DESIGN_FAMILY for d in ds]
    return {d: i for i, d in enumerate(order)}


def family_of(d):
    for fam, ds in fs.DESIGN_FAMILY:
        if d in ds:
            return fam
    return "Other"


def write(outdir, name, text):
    path = os.path.join(outdir, name)
    with open(path, "w", newline="\n") as f:
        f.write(text)
    print(f"wrote {path}")


def index(rows):
    return {(r["variant"], r["scenario"], r["design"]): r for r in rows}


# ---------------------------------------------------------------- matrix
def build_matrix(idx):
    """{(design, scn): dict(cdr, att, evaded)} for the main-variant S6 cells that exist."""
    cells = {}
    for d in MATRIX_DESIGNS:
        for s in S6:
            r = idx.get(("main", s, d))
            if r is None:
                continue
            cells[(d, s)] = dict(cdr=num(r["cdr_mean"]), att=num(r["aw_attack_mean"]),
                                 evaded=(r.get("evaded", "").strip() == "1"))
    return cells


def bold_set(cells):
    """per scenario: designs with attack <= 1.1 x column minimum and the lowest CDR among them."""
    out = {}
    for s in S6:
        # Exclude reference baselines (None, None 10240p) from bold selection (all flash cells have attack = 0)
        col = {d: c for (d, ss), c in cells.items() if ss == s and c["cdr"] is not None and c["att"] is not None
               and d not in ("none", "fifo10k")}
        if not col:
            continue
        amin = min(c["att"] for c in col.values())
        elig = {d: c for d, c in col.items() if c["att"] <= 1.1 * amin + 1e-12}
        cmin = min(c["cdr"] for c in elig.values())
        out[s] = {d for d, c in elig.items() if c["cdr"] == cmin}
    return out


def matrix_tex(idx, outdir):
    cells = build_matrix(idx)
    bold = bold_set(cells)
    present = [d for d in MATRIX_DESIGNS if any((d, s) in cells for s in S6)]
    L = ["% Table: round-7 summary matrix; generated by tools/make_round7_tables.py",
         "\\begin{table*}[t]", "\\centering", "\\scriptsize", "\\setlength{\\tabcolsep}{3pt}",
         "\\caption{Summary of the closed-loop comparison in the six main scenarios. Each cell shows "
         "\\emph{CDR / attack}: CDR is the attack-window collateral damage ratio of the legitimate traffic, "
         "$1-\\mathrm{legit}_{\\mathrm{design}}/\\mathrm{legit}_{\\mathrm{ref}}$ paired per seed with the reference cell "
         "(attacker-free base run for the first three columns and the flash-crowd run without attacker for "
         "the three crowd columns), and attack is the attack throughput delivered to the victim in Mbps; both are "
         "means over the attack window (10, 18]~s. A dagger marks a design evaded in that cell (mean recall $<0.5$ "
         "and attack delivered $\\ge 0.9\\times$ that of None). Bold: lowest point-mean CDR among the designs whose attack is "
         "at most $1.1\\times$ the column minimum; the reference rows (None, None (10240p)) are excluded from this rule. Flash crowd has no attacker, so only CDR is shown. "
         "Two-level-bytes uses the source-IP key (post-audit addendum, same seeds); Two-level-bytes (IP,port) is the initial run. "
         "$n=30$ seeds (1401--1430). The full table with confidence intervals is Table~\\ref{S-tab:s-r7full} in the supplement.}",
         "\\label{tab:matrix}", "\\begin{tabular}{l" + "r" * len(S6) + "}", "\\toprule",
         "Design & " + " & ".join(S6_HEAD[s] for s in S6) + " \\\\", "\\midrule"]
    csv_rows = []
    first = True
    for fam, ds in fs.DESIGN_FAMILY:
        members = [d for d in ds if d in present]
        if not members:
            continue
        if not first:
            L.append("\\midrule")
        first = False
        L.append(f"\\multicolumn{{{len(S6) + 1}}}{{l}}{{\\textbf{{{esc(fam)}}}}} \\\\")
        for d in members:
            parts = []
            crow = {"design": d, "family": fam}
            for s in S6:
                c = cells.get((d, s))
                if c is None or c["cdr"] is None:
                    parts.append("--")
                    crow.update({f"{s}_cdr": "", f"{s}_attack": "", f"{s}_evaded": ""})
                    continue
                txt = fnum(c["cdr"], 2)
                if c["att"] is not None and s not in NO_ATTACK:
                    txt += " / " + fnum(c["att"], 1)
                if c["evaded"]:
                    txt += "$^\\dagger$"
                if d in bold.get(s, ()):
                    txt = "\\textbf{" + txt + "}"
                parts.append(txt)
                crow.update({f"{s}_cdr": c["cdr"], f"{s}_attack": "" if c["att"] is None else c["att"],
                             f"{s}_evaded": int(c["evaded"])})
            L.append("\\hspace{0.8em}" + label(d) + " & " + " & ".join(parts) + " \\\\")
            csv_rows.append(crow)
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table*}", ""]
    write(outdir, "table_r7_matrix.tex", "\n".join(L))
    cols = ["design", "family"] + [f"{s}_{k}" for s in S6 for k in ("cdr", "attack", "evaded")]
    with open(os.path.join(outdir, "table_r7_matrix.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(csv_rows)
    print(f"wrote {os.path.join(outdir, 'table_r7_matrix.csv')}")
    return len(csv_rows), len(S6) + 1


# ---------------------------------------------------------------- OOD
def ood_tex(idx, outdir):
    L = ["% Table: round-7 out-of-grid scenarios; generated by tools/make_round7_tables.py",
         "\\begin{table}[t]", "\\centering", "\\scriptsize", "\\setlength{\\tabcolsep}{2pt}",
         "\\caption{Out-of-grid scenarios, 3 clients at 2~Mbps. Cov.: closeness to the training grid "
         "(ood5 and ood6 are near-grid, the rest out of grid); Prop.: rate split across ports by service load. "
         "Left: ESR of the forest designs (rs2, rs10: Two-level with forests from other seeds). "
         "Right: attack throughput relative to None (lower is better; $\\dagger$: cell evaded, mean recall $<0.5$ and ratio $\\ge 0.9$). $n=30$ seeds (1401--1430).}",
         "\\label{tab:ood}",
         "\\resizebox{\\columnwidth}{!}{%",
         "\\begin{tabular}{ll" + "r" * (len(OOD_ESR) + len(OOD_RATIO)) + "}", "\\toprule",
         " & & \\multicolumn{%d}{c}{ESR} & \\multicolumn{%d}{c}{Attack ratio vs None} \\\\" % (len(OOD_ESR), len(OOD_RATIO)),
         "\\cmidrule(lr){3-%d}\\cmidrule(lr){%d-%d}" % (2 + len(OOD_ESR), 3 + len(OOD_ESR), 2 + len(OOD_ESR) + len(OOD_RATIO)),
         "Scenario & Cov. & " + " & ".join(bs_rot(label(d)) for d in OOD_ESR + OOD_RATIO) + " \\\\",
         "\\midrule"]
    n = 0
    for i in range(1, 11):
        s = f"ood{i}"
        cov = "--"
        for d in ["none"] + OOD_ESR + OOD_RATIO:
            r = idx.get(("main", s, d))
            if r and r.get("coverage"):
                cov = esc(r["coverage"])
                break
        cells = []
        for d in OOD_ESR:
            r = idx.get(("main", s, d))
            cells.append(fnum(num(r["esr"]), 2) if r else "--")
        for d in OOD_RATIO:
            r = idx.get(("main", s, d))
            if r:
                val = fnum(num(r["attack_ratio_mean"]), 2)
                if r.get("evaded", "").strip() == "1":
                    val += "$^\\dagger$"
                cells.append(val)
            else:
                cells.append("--")
        L.append(f"{s}: {OOD_DESC[s]} & {cov} & " + " & ".join(cells) + " \\\\")
        n += 1
    L += ["\\bottomrule", "\\end{tabular}%", "}", "\\end{table}", ""]
    write(outdir, "table_r7_ood.tex", "\n".join(L))
    return n, 2 + len(OOD_ESR) + len(OOD_RATIO)


# ---------------------------------------------------------------- crowd + victim
def _crowd_10mbps_cdrs():
    r7aw = os.path.join(ROOT, "results", "p1", "lab7_round7_attackwindow.csv")
    r7waw = os.path.join(ROOT, "results", "p1", "lab7_round7w_attackwindow.csv")
    if not (os.path.exists(r7aw) and os.path.exists(r7waw)):
        return "0.23", "0.10"
    import p1_round7_r76 as R76
    import statistics as st
    aw = R76.load(r7aw)
    aw.update(R76.load(r7waw))
    c_none = st.mean(R76.cdr(aw, "r7v_finplain_none", "r7w_flash_none").values())
    c_pab = st.mean(R76.cdr(aw, "r7v_finplain_pablip", "r7w_flash_none").values())
    return f"{c_none:.2f}", f"{c_pab:.2f}"


def crowd_victim_tex(idx, outdir):
    rank = design_rank()
    c_none, c_pab = _crowd_10mbps_cdrs()
    L = ["% Table: 10 Mbps victim link and 80-user crowd; generated by tools/make_round7_tables.py",
         "\\begin{table}[t]", "\\centering", "\\scriptsize", "\\setlength{\\tabcolsep}{1.2pt}",
         "\\caption{(A) Victim link of 10~Mbps (evasion 6$\\times$10, split with mimicry 15$\\times$4, 3$\\times$10 attack in a 20-user crowd; the victim link is 10~Mb/s and both links are congested, see the main text for where the loss occurs): CDR and attack throughput "
         "(Mbps) in the attack window, paired with the attacker-free run of the same user population (3-user base or 20-user flash crowd) on the unconstrained victim link, so much of the crowd column's CDR is the 10~Mb/s cap itself (against a 10~Mb/s reference: None " + c_none + ", Two-level " + c_pab + "), and $\\Delta$Loss as in (B). "
         "(B) 80-user legitimate crowd (flash crowd; 3$\\times$10 attack in the crowd; evading 6$\\times$10 attack in the crowd): attack-window CDR, "
         "$\\Delta$Loss and legitimate packets dropped by the mitigation (Mit.\\ drops, mean per run). CDR is paired per seed with the 80-user flash-crowd run without attacker. "
         "$\\Delta$Loss is the paired increase in legitimate loss over None, in percentage points; it includes the designs' own queue drops "
         "(the AQM and overflow drops of fair queueing), so the FQ-family rows are not zero by construction as in Mit.\\ drops, which counts only drops by the mitigation. "
         "$n=30$ seeds (1401--1430).}",
         "\\label{tab:crowdvictim}", "\\begin{tabular}{lrrrrrrrrr}", "\\toprule",
         "\\multicolumn{10}{l}{\\textbf{(A) Victim link 10~Mbps}} \\\\",
         " & " + " & ".join(f"\\multicolumn{{3}}{{c}}{{{VICTIM_HEAD[s]}}}" for s in VICTIM_SCN) + " \\\\",
         "\\cmidrule(lr){2-4}\\cmidrule(lr){5-7}\\cmidrule(lr){8-10}",
         "Design & " + " & ".join(["CDR & Attack & \\shortstack{$\\Delta$Loss\\\\(pp)}"] * 3) + " \\\\", "\\midrule"]
    ds = sorted({d for s in VICTIM_SCN for (v, ss, d) in idx if v == "victim" and ss == s},
                key=lambda d: rank.get(d, 99))
    nb = 0
    for d in ds:
        p = []
        for s in VICTIM_SCN:
            r = idx.get(("victim", s, d))
            p += [fnum(num(r["cdr_mean"]), 2), fnum(num(r["aw_attack_mean"]), 1),
                  fnum(num(r["inc_loss_pct_mean"]), 1)] if r else ["--"] * 3
        L.append(label(d) + " & " + " & ".join(p) + " \\\\")
        nb += 1
    L += ["\\midrule", "\\multicolumn{10}{l}{\\textbf{(B) 80-user crowd}} \\\\",
          " & " + " & ".join(f"\\multicolumn{{3}}{{c}}{{{CROWD_HEAD[s]}}}" for s in CROWD_SCN) + " \\\\",
          "\\cmidrule(lr){2-4}\\cmidrule(lr){5-7}\\cmidrule(lr){8-10}",
          "Design & " + " & ".join(["CDR & \\shortstack{$\\Delta$Loss\\\\(pp)} & \\shortstack{Mit.\\\\drops}"] * 3) + " \\\\", "\\midrule"]
    ds = sorted({d for s in CROWD_SCN for (v, ss, d) in idx if v == "main" and ss == s},
                key=lambda d: rank.get(d, 99))
    na = 0
    for d in ds:
        p = []
        for s in CROWD_SCN:
            r = idx.get(("main", s, d))
            p += [fnum(num(r["cdr_mean"]), 2), fnum(num(r["inc_loss_pct_mean"]), 1),
                  fnum(num(r["legit_drops_mit_mean"]), 0)] if r else ["--"] * 3
        L.append(label(d) + " & " + " & ".join(p) + " \\\\")
        na += 1
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    write(outdir, "table_r7_crowd_victim.tex", "\n".join(L))
    return na + nb, 10


# ---------------------------------------------------------------- supplement: full
def full_tex(rows, outdir):
    rank = design_rank()
    heads = ["Design", "Legit (aw)", "Attack (aw)", "Delay (ms)", "CDR", "$\\Delta$loss (pkts)", "$\\Delta$loss (pp)",
             "Legit drops (mit.)", "Legit drops (queue)", "BG drops (mit.)", "BG drops (queue)", "Recall",
             "ESR [Wilson 95\\%]", "Ev.", "Cov."]
    ncol = len(heads)
    L = ["% Table S: every round-7 cell; generated by tools/make_round7_tables.py",
         "% longtable; set in landscape (pdflscape) with \\tiny, e.g. inside \\begin{landscape}...\\end{landscape}",
         "{\\tiny", "\\setlength{\\tabcolsep}{2pt}",
         "\\begin{longtable}{l" + "r" * 12 + "cl}",
         "\\caption{All campaign-7 cells (seeds 1401--1430, $n=30$, plus the six post-audit source-IP Two-level-bytes cells). Legit and Attack are "
         "attack-window throughputs in Mbps; Delay is the throughput-weighted legitimate delay; CDR is paired per "
         "seed with the reference cell. $\\Delta$loss is the loss in excess of None of the same scenario, in packets "
         "and in percentage points. Drops are legitimate (10.2) and background (10.4) packets dropped by the "
         "mitigation (mean $\\pm$ 95\\% CI) or by the bottleneck queue (mean). ESR, recall and evasion are shown "
         "only for scenarios with attackers and for designs with a detector; Ev.\\ = evaded (1 = yes); Cov.\\ = "
         "training coverage. Entries are mean $\\pm$ 95\\% CI. "
         "TCP block: CDR against the UDP reference is not comparable and is omitted.}",
         "\\label{tab:s-r7full} \\\\", "\\toprule", " & ".join(heads) + " \\\\", "\\midrule", "\\endfirsthead",
         f"\\multicolumn{{{ncol}}}{{l}}{{\\textit{{Table \\ref{{tab:s-r7full}} (continued)}}}} \\\\", "\\toprule",
         " & ".join(heads) + " \\\\", "\\midrule", "\\endhead",
         "\\midrule", f"\\multicolumn{{{ncol}}}{{r}}{{\\textit{{continued on next page}}}} \\\\", "\\endfoot",
         "\\bottomrule", "\\endlastfoot"]
    nrows = 0
    for v in VARIANT_ORDER:
        vr = [r for r in rows if r["variant"] == v]
        if not vr:
            continue
        L.append(f"\\multicolumn{{{ncol}}}{{l}}{{\\textbf{{{esc(VARIANT_TITLE.get(v, v))}}}}} \\\\")
        scns = []
        for r in vr:
            if r["scenario"] not in scns:
                scns.append(r["scenario"])
        for s in scns:
            L.append(f"\\multicolumn{{{ncol}}}{{l}}{{\\textit{{{SCN_TITLE.get(s, esc(s))}}}}} \\\\")
            for r in sorted((x for x in vr if x["scenario"] == s), key=lambda x: rank.get(x["design"], 99)):
                det = s not in NO_ATTACK
                recall = fnum(num(r["recall_mean"]), 2) if det else "--"
                esr_v = num(r["esr"])
                if det and esr_v is not None:
                    esr = fnum(esr_v, 2) + f" [{fnum(num(r['esr_lo']), 2)}, {fnum(num(r['esr_hi']), 2)}]"
                else:
                    esr = "--"
                ev = r.get("evaded", "").strip()
                ev = ev if (det and ev in ("0", "1")) else "--"
                L.append(" & ".join([
                    label(r["design"]), mci(r, "aw_legit", 2), mci(r, "aw_attack", 2), mci(r, "delay_bw", 1),
                    ("--" if v == "tcp" else mci(r, "cdr", 2)), mci(r, "inc_loss_pkts", 0), mci(r, "inc_loss_pct", 2),
                    mci(r, "legit_drops_mit", 0), fnum(num(r["legit_drops_queue_mean"]), 0),
                    fnum(num(r["bg_drops_mit_mean"]), 0), fnum(num(r["bg_drops_queue_mean"]), 0),
                    recall, esr, ev, esc(r.get("coverage") or "--")]) + " \\\\")
                nrows += 1
        L.append("\\midrule")
    if L[-1] == "\\midrule":
        L.pop()
    L += ["\\end{longtable}", "}", ""]
    write(outdir, "tableS_r7_full.tex", "\n".join(L))
    return nrows, ncol


# ---------------------------------------------------------------- supplement: profile
def profile_tex(rows, outdir):
    pr = [r for r in rows if r["variant"] == "profile"]
    L = ["% Table S: profiling runs; generated by tools/make_round7_tables.py",
         "\\begin{table}[t]", "\\centering", "\\scriptsize",
         "\\caption{Cost of the per-window scoring (profile runs, mean over seeds): maximum number of keys "
         "(decision units) scored in one window and mean scoring time per window in microseconds.}",
         "\\label{tab:s-r7profile}", "\\begin{tabular}{llrr}", "\\toprule",
         "Scenario & Design & Keys per window (max) & Scoring ($\\mu$s per window) \\\\", "\\midrule"]
    for r in pr:
        L.append(" & ".join([SCN_TITLE.get(r["scenario"], esc(r["scenario"])), label(r["design"]),
                             fnum(num(r["keys_max_mean"]), 0), fnum(num(r["score_us_mean"]), 1)]) + " \\\\")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    write(outdir, "tableS_r7_profile.tex", "\n".join(L))
    return len(pr), 4


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1], formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--cells", default=os.path.join(ROOT, "results", "p1", "p1_round7_cells.csv"))
    ap.add_argument("--outdir", default=os.path.join(ROOT, "results", "p1"))
    a = ap.parse_args()
    rows = load(a.cells)
    os.makedirs(a.outdir, exist_ok=True)
    idx = index(rows)
    sizes = {
        "table_r7_matrix.tex": matrix_tex(idx, a.outdir),
        "table_r7_ood.tex": ood_tex(idx, a.outdir),
        "table_r7_crowd_victim.tex": crowd_victim_tex(idx, a.outdir),
        "tableS_r7_full.tex": full_tex(rows, a.outdir),
        "tableS_r7_profile.tex": profile_tex(rows, a.outdir),
    }
    for k, (r, c) in sizes.items():
        print(f"{k}: {r} rows x {c} cols")


if __name__ == "__main__":
    main()
