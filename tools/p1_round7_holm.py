"""p1_round7_holm.py - Holm adjustment over every paired contrast of paper 1's round 7.

Family: all contrasts with a p value in results/p1/p1_round7_contrasts.txt (main section; the bootstrap section
has no p values), plus the rule contrasts in p1_round7_r76.txt and p1_round7_r77.txt. "p=<1e-12" is taken as 1e-12;
contrasts with "p=n/a" (zero variance) are left out. Prints each contrast with raw and Holm-adjusted p, sorted by
raw p, and a count of those that stay below 0.05 after adjustment.

Usage (repository root):
    python3 tools/p1_round7_holm.py > results/p1/p1_round7_holm.txt
"""
import re

R = "results/p1/"


def parse_contrasts():
    out = []
    for line in open(R + "p1_round7_contrasts.txt", encoding="utf-8"):
        if line.startswith("# bootstrap"):
            break
        if line.startswith("#") or "|" not in line:
            continue
        parts = [x.strip() for x in line.split("|")]
        p = parts[5].replace("p=", "")
        if p == "n/a":
            continue
        out.append((parts[0], parts[4], 1e-12 if p == "<1e-12" else float(p)))
    return out


def parse_rule_file(name, tag):
    out = []
    for line in open(R + name, encoding="utf-8"):
        m = re.search(r"^\s+(\S+)\s+(\S+)?\s*([+-]\d\.\d+) \[([^\]]+)\] p=(\S+)", line)
        if m and "below" not in (m.group(2) or ""):
            label = f"{tag}.{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
            out.append((label, f"{m.group(3)} [{m.group(4)}]", float(m.group(5))))
    return out


def main():
    fam = parse_contrasts() + parse_rule_file("p1_round7_r76.txt", "R7-6") + parse_rule_file("p1_round7_r77.txt", "R7-7")
    m = len(fam)
    order = sorted(range(m), key=lambda i: fam[i][2])
    adj = [0.0] * m
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * fam[i][2]))
        adj[i] = running
    print(f"# Holm adjustment over {m} paired contrasts (round 7, R7-6, R7-7); alpha 0.05")
    print("# id | estimate [95% CI] | raw p | Holm p | survives")
    for i in order:
        cid, est, p = fam[i]
        print(f"{cid} | {est} | {p:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    print(f"# survive: {sum(a < 0.05 for a in adj)} of {m}")


if __name__ == "__main__":
    main()
