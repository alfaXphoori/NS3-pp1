# Reproducing the Paper's Numbers

This guide regenerates every number, table and figure in `papers/paper1/main.pdf` and
shows how to check that the regenerated values are **identical** to the paper,
not merely close. The simulation is deterministic per seed, and so are the
model training and the analysis scripts. A difference in any digit therefore
means the code, the binary or the environment differs from the one that
produced the paper.

There are three levels. Each one builds confidence in a different layer:

| Level | What it regenerates | Needs | Time |
|---|---|---|---|
| 1. Analysis | statistics, Tables I–II, Figs. 1–6, the PDF | committed CSVs and model files only | minutes |
| 2. Spot check | seed 1 (or 301) of **every** campaign cell, compared row-by-row | a built Lab 7 binary | about 30 minutes |
| 3. Full rerun | training data, both models, all 6,630 campaign runs, then level 1 | a built Lab 7 binary | many hours (see §6) |

The top summary table covers rounds 1–3; Round 7 main-paper tables, figures, and addenda (the primary dataset for `main.pdf`) are detailed in §14. Paper 2 (feedback-induced shift) has its own campaign and gates; see §8.

Run all commands from the ns-3 root **inside the container**
(`/workspace/ns-3-allinone/ns-3-dev`), unless a step says otherwise.
`tools/`, `results/`, `labs/` and `scratch/` are mounted from the host; `papers/paper1/`
is **not** mounted.

---

## 1. Verification record

Checked on 2026-10-05 in `ns3_container`, the container that produced every
committed result (see §2):

| Artifact | Regenerated from | Result |
|---|---|---|
| `papers/paper1/tables/table1_summary.tex`, `table2_feature_usage.tex` | `tools/make_tables.py` | byte-identical |
| `papers/paper1/figs/fig1`–`fig6` (PDF) | `tools/plot_fig1.py` … `plot_fig6.py` | byte-identical except the PDF `CreationDate` line |
| `results/p1/lab7_stats_dist.csv`, `lab7_stats_flash.csv` | `tools/stats_tests.py` | byte-identical (flash: baseline order matters, §5.3) |
| `results/p1/lab7_stats_evade.csv` | `tools/stats_tests.py` | identical except one p-value in its 17th significant digit (§5.4) |
| `results/p1/lab7_evasion_aggregated.csv`, `lab7_rq5confirm_aggregated.csv` | `tools/aggregate_lab6.py` | byte-identical |
| `results/p1/lab7_aggregated.csv` | — | **stale, not used by the paper** (§5.5) |
| `results/p1/ids_model.txt` | `tools/train_ids_model.py` on `lab7_train_features.csv` | all 50 trees identical; one extra header line (§5.1) |
| `results/p1/ids_model_adv.txt` | `tools/collect_lab7_adv_training.sh` + `train_ids_model.py` | byte-identical |
| `results/p1/ids_model_adv_train.log` | `train_ids_model.py` rerun on 2026-10-25 (§14) | model byte-identical; the original log was never kept |
| C++ scorer vs. scikit-learn, base model | `tools/test_model_roundtrip.py` | 17,748/17,748 rows within 1e-6 |
| C++ scorer vs. scikit-learn, adversarial model | `tools/test_model_roundtrip.py` | 22,059/22,059 rows within 1e-6 (golden file from the byte-identical retrain, §5.10) |
| `results/p1/lab7_train_features.csv` | `tools/collect_lab7_training.sh` | byte-identical (180 runs) |
| Stage B, seed 1, all cells | `tools/run_lab7_sweep.sh` | 85/85 cells identical in every shared column |
| Stage C+D, seed 1, all cells | `tools/run_lab7_evasion.sh` | 108/108 cells identical in every column |
| RQ5, seed 301, all cells | `tools/run_rq5_confirm.sh` | 28/28 cells identical in every column |
| Similarity index of the manuscript (§7) | `tools/similarity_corpus.py --from-manifest` + `tools/similarity_check.py 8` | 0.22% and the same 26 matching sources, reproduced from the manifest on 2026-10-08 |

On 2026-10-06 the same checks were repeated in a fresh image built from the
pinned `Dockerfile` (`ns3-simulator:pinned`, §2.2). It reproduced the same
toolchain versions and the same commit for every contrib module. It passed
`verify_lab7.sh` (10/10), `test_legit_rate_scaling.sh` and the base-model
round-trip. Level 2 matched on 85/85, 108/108 and 28/28 cells, and level 1
reproduced the statistics, both tables and all six figures identically.

On 2026-10-16 Table I was redesigned for the TNSM revision (paper labels,
attack-window delay, recall, time to detect), so the 2026-10-05 byte-identity
record above no longer applies to `table1_summary.tex`. Its run-level values are
unchanged after rounding. Tables III and IV and the revision campaign are new (§9).
On 2026-10-17 Tables I, III and IV were regenerated with attack-window columns,
so no earlier byte-identity record for them applies. Tables V and VI, the
supplement tables and the round-3 campaign are new (§10).

Not yet verified: a full rerun of all 6,630 campaign runs, and an image whose
`ubuntu:24.04` base is pulled fresh from Docker Hub rather than taken from
the reference image (§2.2).

---

## 2. Environment

### 2.1 The environment that produced the results

| Component | Version |
|---|---|
| Container | `ns3_container`, from image `ns3-simulator:latest` (`1f08f2f0`, built 2026-09-03) |
| OS | Ubuntu 24.04 |
| ns-3 | `ns-3-dev` commit `a16f74383ac260cbdae6e93fc78276f01b078aa4` (`ns-3.48-184-ga16f74383`) |
| ns-3-allinone | commit `a5438371ea695cbab75c7462198642b5b3552b8d` |
| Build | `./ns3 configure --enable-examples --enable-tests --build-profile=default` |
| Compiler / CMake | GCC 13.3.0 / CMake 3.28.3 |
| Python | 3.12.3, scikit-learn 1.4.1 (`python3-sklearn 1.4.1.post1+dfsg-1build1`), NumPy 1.26.4, matplotlib 3.6.3 |

scikit-learn is **not** in image `1f08f2f0`. It was installed into
`ns3_container` by hand with `apt-get install python3-sklearn`. The
`Dockerfile` now installs it as its last layer.

### 2.2 Building a fresh environment

The `Dockerfile` pins both ns-3 commits above, and the build fails if
`ns-3-dev` does not end up at the pinned commit. An image built from it on
2026-10-06 (`ns3-simulator:pinned`) reproduced every level 1 and level 2
result (§1), so it is a valid replacement for `ns3_container`. That image was
built on the original `ubuntu:24.04` base layer (see below). The apt
packages, however, were fetched fresh on 2026-10-06 and still resolved to
the versions in §2.1.

> **Do not run `docker compose up --build` on the machine that holds
> `ns3_container`.** `docker-compose.yml` names both the image
> (`ns3-simulator:latest`) and the container (`ns3_container`), so a rebuild
> replaces the reference environment. Build the candidate under another tag
> instead, and run it with the same mounts:
>
> ```bash
> docker build -t ns3-simulator:pinned .
> docker run -it --rm --name ns3_pinned \
>   -v "$PWD/scratch:/workspace/ns-3-allinone/ns-3-dev/scratch" \
>   -v "$PWD/labs:/workspace/ns-3-allinone/ns-3-dev/scratch/labs" \
>   -v "$PWD/tools:/workspace/ns-3-allinone/ns-3-dev/tools" \
>   -v "$PWD/results:/workspace/ns-3-allinone/ns-3-dev/results" \
>   -w /workspace/ns-3-allinone/ns-3-dev ns3-simulator:pinned bash
> ```
>
> Then run level 2 (§4) inside it. If every row matches, the pinned image is a
> valid replacement.

The `ubuntu:24.04` base image is not pinned by digest. A later rebuild can
therefore pick up newer Ubuntu packages, scikit-learn included. Compare
`python3 -c "import sklearn; print(sklearn.__version__)"` with the table
above.

**Building on the original base layer.** On the reference machine,
`docker pull` fails because Docker Desktop's credential helper cannot reach
the Windows credential store (`A specified logon session does not exist`).
The pinned image was therefore built on the base layer of the reference
image itself, diffID `sha256:b9a65b3c65ab22d490085bd0bf5490e2409da8748b406870f2463bdc41cd6795`,
which is also the most faithful choice. That layer is kept locally as
`ns3-ubuntu-base:2026-09-03`. To recreate and use it:

```bash
# extract the first layer of the reference image (keep files < 120 MB only)
mkdir base && docker save ns3-simulator:latest | python3 -c "
import tarfile,sys,os
with tarfile.open(fileobj=sys.stdin.buffer,mode='r|') as t:
    for m in t:
        if m.isfile() and m.size<120*2**20:
            open(os.path.join('base',m.name.replace('/','__')),'wb').write(t.extractfile(m).read())"
# the ~30 MB gzip blob is the base layer; its uncompressed sha256 must equal the diffID above
gzip -dc base/blobs__sha256__<~30MB blob> > base.tar && sha256sum base.tar
docker import --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'     --change 'CMD ["/bin/bash"]' base.tar ns3-ubuntu-base:2026-09-03
docker build --build-context ubuntu:24.04=docker-image://ns3-ubuntu-base:2026-09-03     -t ns3-simulator:pinned .
```

`--build-context` replaces `FROM ubuntu:24.04` for this build only. The
Dockerfile and the machine's `ubuntu:24.04` tag are left untouched. The build
takes about 45 minutes on 8 cores.

### 2.3 Build the simulator

```bash
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
bash tools/verify_lab7.sh            # invariant gate; every check must pass
bash tools/test_legit_rate_scaling.sh
```

Every campaign script runs `./ns3 run --no-build` for speed, so the binary
must be built first and **rebuilt after any change under `labs/`**.

---

## 3. Level 1 — regenerate the paper from committed data

These commands read only committed files: `results/p1/lab7_summary.csv`,
`lab7_timeseries.csv`, `lab7_evasion_summary.csv`,
`lab7_rq5confirm_summary.csv`, `ids_model.txt` and `ids_model_adv.txt`.
Write to a scratch directory, so that the output can be compared with what is
already there:

```bash
OUT=/tmp/repro; mkdir -p $OUT/figs $OUT/tables

# Statistics (Welch's t-test + Cohen's d) — baseline order is part of the output
python3 tools/stats_tests.py results/p1/lab7_rq5confirm_summary.csv \
    --proposed rq5_evade_twolevelcl \
    --baselines rq5_evade_mladv,rq5_evade_cladv,rq5_evade_aggregate,rq5_evade_twolevel \
    --out $OUT/lab7_stats_evade.csv
python3 tools/stats_tests.py results/p1/lab7_rq5confirm_summary.csv \
    --proposed rq5_flash_twolevelcl \
    --baselines rq5_flash_aggregate,rq5_flash_mladv \
    --out $OUT/lab7_stats_flash.csv
python3 tools/stats_tests.py results/p1/lab7_rq5confirm_summary.csv \
    --proposed rq5_dist_twolevelcl \
    --baselines rq5_dist_mladv,rq5_dist_aggregate,rq5_dist_twolevel \
    --out $OUT/lab7_stats_dist.csv

# Means and 95% CIs
python3 tools/aggregate_lab6.py results/p1/lab7_evasion_summary.csv \
    --group-by scenario,defense,evade_size,evade_port,evade_shape \
    --baseline base_noattack --out $OUT/lab7_evasion_aggregated.csv
python3 tools/aggregate_lab6.py results/p1/lab7_rq5confirm_summary.csv \
    --group-by scenario,defense --baseline rq5_base \
    --out $OUT/lab7_rq5confirm_aggregated.csv

# Attack-window metrics (10 < t <= 18 s), read by make_tables.py for Table I
python3 tools/test_attack_window_metrics.py
python3 tools/attack_window_metrics.py results/p1/lab7_rq5confirm_timeseries.csv \
    --out results/p1/lab7_rq5confirm_attackwindow.csv

# Tables and figures
python3 tools/make_tables.py --outdir $OUT/tables
for i in 1 2 3 4 5 6; do python3 tools/plot_fig$i.py --outdir $OUT/figs; done
```

Compare the outputs:

```bash
for f in lab7_stats_dist lab7_stats_flash lab7_stats_evade \
         lab7_evasion_aggregated lab7_rq5confirm_aggregated; do
    cmp $OUT/$f.csv results/p1/$f.csv && echo "$f identical"
done
```

`papers/paper1/` is not mounted in the container. To compare tables and figures,
copy them in from the host (`docker cp papers/paper1/tables ns3_container:/tmp/repro/paper_tables`,
and the same for `papers/paper1/figs`), then run:

```bash
cd /tmp/repro
for t in table1_summary table2_feature_usage; do cmp tables/$t.tex paper_tables/$t.tex && echo "$t identical"; done
for f in paper_figs/*.pdf; do b=$(basename $f)
    cmp -s <(grep -av CreationDate figs/$b) <(grep -av CreationDate $f) && echo "$b identical"; done
```

To rebuild the paper, copy `figs/*.pdf` into `papers/paper1/figs/` and
`tables/*.tex` into `papers/paper1/tables/` on the host. Then, from `papers/paper1/`, run
`latexmk -pdf main.tex`. Never edit the copies in `papers/paper1/` by hand.

### Where each paper artifact comes from

| Paper artifact | Script | Input |
|---|---|---|
| Fig. 1 (time series) | `plot_fig1.py` | `lab7_timeseries.csv`, `ids_model.txt` |
| Fig. 2 (ESR vs. per-source rate) | `plot_fig2.py` | `lab7_evasion_summary.csv` |
| Fig. 3 (DR vs. FPR) | `plot_fig3.py` | `lab7_summary.csv` |
| Fig. 4 (CDR vs. λ) | `plot_fig4.py` | `lab7_summary.csv` |
| Fig. 5 (evasion ablation) | `plot_fig5.py` | `lab7_evasion_summary.csv` |
| Fig. 6 (ESR vs. collateral) | `plot_fig6.py` | `lab7_rq5confirm_summary.csv` |
| Table I | `make_tables.py` | `lab7_rq5confirm_summary.csv`, `lab7_rq5confirm_attackwindow.csv` |
| Table III (trigger sweep), Table IV (attacks against P) | `make_revision_tables.py` | `lab7_revision_*_summary.csv`, `lab7_revision_attackwindow.csv` (§9) |
| revision-block p-values, Cohen's d | `stats_tests.py` | merged `lab7_revision_*_summary.csv` (§9) |
| Table II (feature usage) | `make_tables.py` | `ids_model.txt`, `ids_model_adv.txt` |
| p-values, Cohen's d | `stats_tests.py` | `lab7_rq5confirm_summary.csv` |
| in-text means and CIs | `aggregate_lab6.py` | the three summary CSVs |

---

## 4. Level 2 — spot-check the simulator

Run seed 1 of every Stage B and Stage C+D cell, and seed 301 of every RQ5
cell, into a scratch prefix. Then compare each row with the committed one,
column by column:

```bash
SEEDS=1 PREFIX=/tmp/repro/camp_b bash tools/run_lab7_sweep.sh
SEEDS=1 PREFIX=/tmp/repro/camp_e bash tools/run_lab7_evasion.sh
SEEDS=1 PREFIX=/tmp/repro/camp_r bash tools/run_rq5_confirm.sh

python3 tools/compare_summaries.py /tmp/repro/camp_b_summary.csv results/p1/lab7_summary.csv
python3 tools/compare_summaries.py /tmp/repro/camp_e_summary.csv results/p1/lab7_evasion_summary.csv
python3 tools/compare_summaries.py /tmp/repro/camp_r_summary.csv results/p1/lab7_rq5confirm_summary.csv
```

The three campaigns are independent and can run in parallel.
`compare_summaries.py` compares every column as text and exits non-zero on
any difference. For Stage B it reports three columns that only the
reproduction has (`evade_size`, `evade_port`, `evade_shape`; see §5.6) and
does not compare them.

To check other seeds, set `SEEDS=n` (seeds 1..n). For RQ5, also set
`SEED_BASE=300` (the default), which gives seeds 301..300+n.

---

## 5. Traps — each one breaks exact reproduction silently

### 5.1 The Stage B model has no `threshold_low` line

`results/p1/ids_model.txt` was trained before Stage D existed, so its header has
no `threshold_low:` line. Today's `train_ids_model.py` always writes one. For
this model it writes `threshold_low: 0.02`. The trees are otherwise identical.

When that line is absent, the C++ loader falls back to the normal threshold
(`labs/ids/ids-detector.cc`, `ThresholdLow()`). So in the committed Stage B
campaign, `twolevel` and `twolevel_cl` never lowered their per-source
threshold. To reproduce the committed Stage B campaign exactly with a
retrained model, delete the line:

```bash
sed -i '/^threshold_low:/d' results/p1/ids_model.txt
```

With the line kept, seed 1 of all eight Stage B two-level cells still matched
on 2026-10-05, but the other seeds have not been checked that way.

### 5.2 The adversarial training data has a fixed row order

Random-forest bootstrapping samples by row position, so row order decides the
trees. `tools/collect_lab7_adv_training.sh` reproduces the order that was used:
all base rows first, then the low-rate attacks in the order **15×4, 20×3,
30×2, 12×5 Mbps** (seeds 201–215 each). The design document lists them as
12, 15, 20, 30. That order gives a different model: only 44 of 50 trees
match.

### 5.3 `stats_tests.py` writes rows in the order of `--baselines`

The values do not depend on the order, but the file layout does. Use the
orders in §3 for a byte-identical comparison.

### 5.4 One p-value differs in its 17th significant digit

In `lab7_stats_evade.csv`, the `attack_throughput_mbps` row for
`rq5_evade_twolevelcl` vs. `rq5_evade_twolevel` regenerates as
`1.4868606806025684e-10`. The committed value is `…686e-10`. That file
predates the final commit of `stats_tests.py`. The difference is in the last
floating-point digit and cannot affect any reported value.

### 5.5 `results/p1/lab7_aggregated.csv` is stale

It was committed in `20ea716`, when Stage B had 73 cells. Stage B has 85
cells now, and the file has no `esr` column. No figure, table or in-text
number reads it, so do not use it as a reproduction target.

### 5.6 `lab7_summary.csv` has fewer columns than the current binary writes

Stage B was collected before the `--evadeSize/--evadePort/--evadeShape` flags
existed. The current binary appends those three columns, all `0` for Stage B,
and the committed file lacks them.

### 5.7 Campaign scripts resume by default

With `RESUME=1` (the default), a script skips every `(scenario, seed)` pair
already present in `<PREFIX>_summary.csv`. Rerunning into `results/` therefore
does nothing for completed cells. To regenerate from scratch, use a new
`PREFIX`, or delete the old summary and time-series files first and set
`RESUME=0`.

### 5.8 Stage C and Stage D share one file

`lab7_evasion_summary.csv` holds 3,240 rows, a cumulative total that already
includes Stage C's 2,250. A full rerun of `run_lab7_evasion.sh` produces 3,240
rows, not 5,490.

### 5.9 Order of model-dependent steps

Both campaigns that use `ids_model_adv.txt` (Stage C+D and RQ5) must run
after it is trained. Stage B uses only `ids_model.txt`, including for its
`twolevel` and `twolevel_cl` cells. This is deliberate, so that Fig. 1
isolates the detector architecture from the training data.

### 5.10 A golden file only tests the model it was trained with

`test_model_roundtrip.py` compares the C++ scorer with the `sklearn_score`
column of a golden file. That column comes from the forest held in memory
during the training run that wrote the golden file. If the model file under
test came from a different run, the gate reports mismatches that say nothing
about the C++ scorer. That happened on 2026-10-05: a golden file from a
retrain that used the wrong row order (§5.2) failed 249 of 22,059 rows by
6.4e-6 against the committed `ids_model_adv.txt`. With the golden file from
the byte-identical retrain, the same model passes 22,059/22,059. Always pass
`--model` and `--golden` from the same `train_ids_model.py` invocation, and
`cmp` the model against the committed one first.

---

## 6. Level 3 — full rerun from scratch

Rerun into the default `results/` paths only after backing up the committed
files, or use a fresh `PREFIX` and compare afterwards with
`compare_summaries.py`.

```bash
# 1. Base training data (seeds 101-130, 180 runs, --defense=none)
bash tools/collect_lab7_training.sh

# 2. Base model (Stage B). Delete threshold_low to match the committed file (§5.1)
python3 tools/train_ids_model.py results/p1/lab7_train_features.csv \
    --train-seeds 101-120 --test-seeds 121-130 \
    --out results/p1/ids_model.txt --golden results/p1/ids_model_golden.csv
sed -i '/^threshold_low:/d' results/p1/ids_model.txt

# 3. Adversarial training data (seeds 201-215, 60 runs) and model
bash tools/collect_lab7_adv_training.sh
python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv \
    --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 \
    --out results/p1/ids_model_adv.txt --golden results/p1/ids_model_adv_golden.csv
#    expected test confusion matrix: [[19411 0] [0 2648]], threshold_low = 0.04

# 4. C++ inference must match scikit-learn (tolerance 1e-6)
cmake --build cmake-cache --target scratch_labs_ids_score_tool -j 4
python3 tools/test_model_roundtrip.py --model results/p1/ids_model.txt \
    --golden results/p1/ids_model_golden.csv \
    --scorer ./build/scratch/labs/ns3-dev-ids_score_tool-default

python3 tools/test_model_roundtrip.py --model results/p1/ids_model_adv.txt     --golden results/p1/ids_model_adv_golden.csv     --scorer ./build/scratch/labs/ns3-dev-ids_score_tool-default
#    the golden file must come from the same run as the model, see §5.10

# 5. Campaigns (seeds 1-30, 1-30, 301-330)
bash tools/run_lab7_sweep.sh       # 2,550 runs -> results/p1/lab7_summary.csv, lab7_timeseries.csv
bash tools/run_lab7_evasion.sh     # 3,240 runs -> results/p1/lab7_evasion_summary.csv
bash tools/run_rq5_confirm.sh      #   840 runs -> results/p1/lab7_rq5confirm_summary.csv

# 6. Analysis: level 1 (§3)
```

Steps 1 and 3 can run in parallel with each other. In step 5, Stage B can
start as soon as step 2 is done, and the other two after step 3. Measured
throughput on the reference machine (8 cores, six jobs in parallel) was about
3.5 s per Stage B run, 4 s per Stage C+D run and 6 s per RQ5 run, per job. With
the three campaigns in parallel, a full rerun therefore takes roughly 4 hours of
wall time; Stage C+D, at about 3,240 × 4 s, is the longest. The 240
training-data runs add about 15 minutes.

`lab7_train_features.csv` (about 6.3 MB) and the Stage C+D time series (about
9.7 MB) are not committed. Steps 1 and 5 regenerate them.

---

## 7. Similarity (plagiarism) check

The manuscript was checked against public literature without sending its text
anywhere. Public documents were downloaded and compared locally.

- **Corpus:** 947 works from OpenAlex. It contains every reference in
  `papers/paper1/refs.bib`, plus the top results of ten topical queries listed in the
  manifest. It has open-access full text for 427 works and abstracts for 883.
- **Manifest:** `results/p1/similarity_manifest.json` (committed) records each
  document's OpenAlex ID, DOI, the PDF URL used, and the SHA-256 of its
  normalised abstract and full text. The texts themselves are publishers'
  copyright and are not committed.
- **Comparison:** the manuscript's prose, captions and tables (not the
  bibliography) are compared against the corpus. A span counts only if at
  least $N = 8$ consecutive words match.

To reproduce the recorded result, run from the repository root on the host
(needs `pymupdf`):

```bash
python tools/similarity_corpus.py --from-manifest results/p1/similarity_manifest.json
python tools/similarity_check.py 8      # writes results/p1/similarity/report.json
```

**Recorded result** (manuscript at `4ea9e84`, unchanged in `0969859`):

- 8,699 manuscript words.
- Similarity index 0.22%.
- 26 sources with a match. Every match is boilerplate: "the rest of the paper
  is organized as follows" and the title-level phrase "intrusion detection for
  distributed denial-of-service (DDoS) attacks".

Rebuilding the corpus from the manifest on 2026-10-08 gave the same 0.22% and
the same 26 sources. Re-running `python tools/similarity_check.py 8` on the revised
manuscript (9,970 words, 947 corpus documents) gives a 0.00% similarity index
(0 matching sources at $N = 8$).

**Drift.** Rebuilding from the manifest reports every document whose text no
longer matches its recorded hash. On 2026-10-08, 12 of roughly 1,300 abstract
and full-text parts differed, mostly downloads that failed or returned a
different file. With the three retries each download now gets, a second
rebuild left 5 parts differing. Both rebuilds still gave 0.22% and the same 26
sources. A differing part changes the corpus, so if the index moves, check
that list first.

Running `python tools/similarity_corpus.py` without `--from-manifest` builds a
fresh corpus from today's search results and overwrites the manifest. The
result is a new check, not a reproduction.

**Limits.** Most paywalled IEEE and Elsevier full texts are not in the corpus,
whereas CrossCheck/iThenticate, which TNSM runs at submission, has them. The
check does not assess AI-generated text.


---

## 8. Paper 2 — feedback-induced shift (branch `p2/feedback-shift`)

Paper 2 extends the Lab 7 testbed behind flags whose defaults leave paper 1
byte-identical. Design: `docs/specs/2026-10-08-feedback-induced-shift-design.md`.
Plan: `docs/plans/2026-10-08-feedback-induced-shift.md` (Task 11 is
the campaign). Pilot: `docs/research/P2_PILOT.md`.

**Seed blocks** (disjoint from paper 1's 1-30, 101-130, 201-215 and 301-330):
m0 401-430; round r 401+100r to 430+100r (r = 1..4); ε sensitivity 901-930;
evaluation 1001-1030.

**Gates.** `tools/verify_lab7.sh` runs gates 1-8 and 10-14 by default. Gate 9
reruns seed 1 of all three paper 1 campaigns (about 9 minutes) and runs only
with `GATE9=1`:

| Gate | Checks |
|---|---|
| 9 | default flags reproduce seed 1 of Stage B, Stage C+D and RQ5 (85/85, 108/108, 28/28 cells) |
| 10 | UDP + static attacker: featureCsv of `none` and oracle λ=1 identical byte-for-byte |
| 11 | flagged TCP users send less (Σ`pkt_rate` flagged vs no mitigation < 0.9 over 3 seeds; measured 0.736) |
| 12a-c | `--holdoutEps=0` equals no flag byte-for-byte; ε=1 gives zero mitigation drops; exempt attack packets at ε=0.1 stay within one host's share |
| 13a-b | no mitigation keeps the attacker at stage 0; stages 1 and 2 keep the nominal total rate |
| 14 | IPW weights with p=1 on every row give the same model as no weights, and pass the round-trip |

`tools/test_lab7_p2_flags.sh` covers the flag-conflict checks (plan Review
Focus 1-3).

**Campaign, in order.** Every command resumes: rerun it after a crash. Round r
needs the model from round r-1. Run inside the container:

```bash
GATE9=1 bash tools/verify_lab7.sh && bash tools/test_lab7_p2_flags.sh

# Step 2: m0 (210 runs)
bash tools/run_lab7_loop.sh m0

# Step 3: rounds 1-4 x 6 regimes (5,040 runs)
for r in 1 2 3 4; do for g in naive oracle proposed noipw est robust; do
  bash tools/run_lab7_loop.sh round $r $g || exit 1; done; done

# Step 4: evaluation and counterfactuals (round 0 is shared, so fewer than 2,520 + 180 runs)
for g in static naive oracle proposed noipw est robust; do for r in 0 1 2 4; do
  bash tools/run_lab7_loop.sh eval $g $r || exit 1; done; done
bash tools/run_lab7_loop.sh cf

# Step 5: ε sensitivity on block 901
for e in 0.05 0.10 0.20; do d=results/p2/eps${e/./}
  mkdir -p $d/models $d/data && cp results/p2/campaign/models/m0*.txt $d/models/ && cp results/p2/campaign/data/m0.csv $d/data/
  WORK=$d EPS=$e ROUND_SEED_BASE=901 bash tools/run_lab7_loop.sh round 1 proposed
  WORK=$d bash tools/run_lab7_loop.sh eval proposed 1; done

# Step 6: UDP control (paper 1 model as m0)
U="WORK=results/p2/udp LEGIT_TRANSPORT=udp ATTACKER_MODE=static M0_OVERRIDE=results/p1/ids_model.txt"
for g in static naive; do for r in 1 2; do env $U bash tools/run_lab7_loop.sh round $r $g; done; done
env $U bash tools/run_lab7_loop.sh eval static 0
env $U bash tools/run_lab7_loop.sh eval naive 2
env $U bash tools/run_lab7_loop.sh cf

# Step 7: gate 9 again, so the campaign ran on a binary that still gives paper 1
GATE9=1 bash tools/verify_lab7.sh
```

On the reference machine (JOBS=4, code `e46a028`) the campaign took 9 h 08 min
(2026-10-08 16:53 to 2026-10-09 02:01 UTC). Step 3 took 4 h 25 min and Step 4
2 h 55 min. JOBS=8 is not faster (`P2_PILOT.md`).

**Analysis.**

```bash
# pre-registered spiral criterion (spec §7) -> spiral.csv, spiral_verdict.csv
python3 tools/p2_stats.py --work results/p2/campaign --out results/p2/campaign/spiral.csv

# RQ1 shift: merge the per-run featureCsv of each label, then compare
python3 tools/shift_metrics.py compare --treated <m0__sc> --control <cfnone__sc> --out results/p2/campaign/shift_<sc>_cfnone.csv [--impute]
```

The plan's Task 11 Step 8 has the full RQ1 loop: m0 against CF-none and
against CF-frozen, CF-frozen against CF-none (`_user`), each with and without
`--impute`, for both `results/p2/campaign` and `results/p2/udp`. That is 36 comparisons
at the default `--boot 1000 --perm 200`. Run serially they take more than
15 minutes each; 7 in parallel finished in about 1 h 50 min.

The post-hoc FPR analysis, which excludes the window (attack_stop,
attack_stop + 1] and was not pre-registered (see `HANDOFF.md` §11):

```bash
python3 tools/p2_posthoc.py --work results/p2/campaign --out results/p2/campaign/posthoc_fpr_boundary.csv
```

Before computing FPR it rebuilds each per-row TwoLevel decision. It stops if
the counts differ from tp/fp/tn/fn in any run's summary.

**What is committed** (`ef536a8`, `git add -f`, because `results/` is ignored):
all models, `results/p2/campaign/{eval,cf}_summary.csv`, `spiral*.csv`, `shift_*.csv`,
`data/*_summary.csv`, `results/p2/eps*/eval_summary.csv`,
`results/p2/udp/*.csv` and `results/p2/campaign/posthoc_fpr_boundary.csv`. The per-run
files under `runs/` and the merged training data `data/<regime>_r<r>.csv` are
not committed. `p2_stats.py` needs the training data for the M criterion,
while `shift_metrics.py` and `p2_posthoc.py` need the per-run featureCsv, so
all three need Steps 2-6 rerun on a fresh clone.

---

## 9. Paper 1 revision campaign (reviewer-requested, seeds 1101-1130)

Added for the TNSM revision: a trigger-threshold sweep for P and three attacker
designs aimed at it (splitting with mimicry, low-rate mimicry under the trigger,
an attack inside a flash crowd), plus B0/B2/B1-agg reference cells; a second
round added P and B1-agg on clean traffic at every trigger (`clean`), constant-rate
6-host attacks at 2.0-3.5 Mbps (`bytes`) and P at 1000/2000 pps on the 3.5 Mbps
case (`bytestrig`). 88 cells x 30 seeds = 2,640 runs on seed block 1101-1130, disjoint from every other block
of paper 1 and paper 2. Code `run_p1_revision.sh`; it uses the default flags of
the current binary, which gate 9 of `verify_lab7.sh` ties to paper 1.

Run inside the container. The groups write separate files, so they can run
in parallel (about 33 min wall time with all five at once on 8 cores):

```bash
for g in base trig split under fin clean bytes bytestrig; do GROUP=$g bash tools/run_p1_revision.sh & done; wait
# -> results/p1/lab7_revision_{base,trig,split,under,fin,clean,bytes,bytestrig}_{summary,timeseries}.csv

python3 tools/attack_window_metrics.py results/p1/lab7_revision_{base,trig,split,under,fin,clean,bytes,bytestrig}_timeseries.csv \
    --out results/p1/lab7_revision_attackwindow.csv
python3 tools/make_revision_tables.py --outdir results/p1   # -> table3_trigger_sweep, table4_new_attacks
bash tools/p1_revision_stats.sh                             # -> lab7_revision_stats_*.csv
```

Copy `results/p1/table3_trigger_sweep.tex` and `table4_new_attacks.tex` into
`papers/paper1/tables/`. The pilot used to check the script ran one seed per
cell (`SEEDS=1 PREFIX_BASE=/tmp/rev_pilot`) and took 69 s.

---

## 10. Paper 1 round-3 campaign (seeds 1201-1230)

Added for the second TNSM revision: deployable aggregate baselines (a token-bucket
limiter and FQ-CoDel), a per-source-IP decision key, a fixed-lambda ablation, a
non-ML two-level baseline, trigger sensitivity, and supplementary TCP, clean-load,
tau_low, score, pulse-wave and queue-size checks. Seed block 1201-1230, disjoint
from every other block of papers 1 and 2. Code `run_p1_round3.sh`. Every cell has
30 seeds and writes `--round3Csv=1` columns (`bg_drops`, `decision_key`).

**New simulator flags** (`labs/lab7_closed_loop_ids.cc`). Every default leaves the
old behaviour unchanged; gate 9 of `verify_lab7.sh` passed after both round-3 code
changes (seed 1 of Stage B, Stage C+D and RQ5 identical):

| Flag | Effect |
|---|---|
| `--defense=aggregate_rl` | B1-agg-RL: token-bucket limiter on the whole bottleneck, active while the aggregate trigger fires |
| `--rlRate`, `--rlBurst` | its rate and burst (paper: 18 Mbps, 15,000 B; trigger `--threshold=3000`) |
| `--defense=fq` | `FqCoDelQueueDisc` on the bottleneck, no detector |
| `--defense=twolevel_thr` | B1-2L: non-ML two-level; per-source `pkt_rate` threshold `--ppsLevel2` (1000) lowered to `--ppsLevel2Low` (515) while the trigger fires |
| `--decisionKey=srcip` | decide per source IP instead of (IP, destination port) |
| `--round3Csv=1` | append `bg_drops` and `decision_key` to the summary |
| `--tauLow=<x>` | override `threshold_low` of the model file |
| `--pulseOn`, `--pulseOff` | pulse-wave attacker, seconds on and off |
| `--queueMaxSize=<n>p` | bottleneck queue size in packets |

515 pps is the largest benign training `pkt_rate` (467) plus 10%.

**Build** (rebuild after any change under `labs/`), then run the gate:

```bash
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
GATE9=1 bash tools/verify_lab7.sh      # gate 9 passes; gate 14 fails only where scikit-learn is missing
```

Gate 14 needs scikit-learn (§2.1). The container used for round 3 lacked it, so
gate 14 failed there; this is an environment issue, not a code defect.

**Run.** Groups write separate files (`results/p1/lab7_round3_<group>_{summary,timeseries}.csv`),
so they run in parallel:

```bash
for g in refs agg key lam thr trig1000 tcp clean10 tau scores pulse queue; do
  GROUP=$g bash tools/run_p1_round3.sh & done; wait
```

Never edit `run_p1_round3.sh` while it runs: bash reads scripts incrementally, so
an edit corrupts the running jobs. It resumes like §5.7.

| Group | Cells | Content |
|---|---:|---|
| refs | 31 | B0, B2, B3-cl, B1-agg, P on six scenarios, plus the CDR bases |
| agg | 12 | B1-agg-RL and FQ on six scenarios |
| key | 12 | IP-keyed B2, B3-cl, P on evade, split15, finevade, split30 |
| lam | 12 | fixed lambda = 1: B2, P-abl on five scenarios, B1-agg on two |
| thr | 6 | B1-2L on six scenarios |
| trig1000 | 12 | P and B1-agg-RL at trigger 1000 pps |
| tcp | 29 | supplement S1: TCP legitimate users |
| clean10 | 5 | supplement S4: 10 clients, no attacker |
| tau | 9 | supplement S2: tau_low 0.06, 0.08, 0.10 |
| scores | 4 | per-row P scores (`--extendedCsv=1 --featureCsv=...`) |
| pulse | 8 | supplement S3: pulse-wave attacker |
| queue | 6 | queue size 100p and 250p |

That is 146 cells x 30 seeds = 4,380 runs. The `scores` group has an extended
summary header, so do not merge its summary with other groups.

**Attack-window metrics, decision rules, tables.**

```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round3_{refs,agg,key,lam,thr,trig1000,tcp,clean10,tau,scores,pulse,queue}_timeseries.csv \
    --out results/p1/lab7_round3_attackwindow.csv

python3 tools/p1_round3_decision.py        # -> results/p1/lab7_round3_decision.txt
python3 tools/make_round3_tables.py --tables all --outdir results/p1
```

The decision script applies four rules fixed before the runs (see
`papers/paper1/NOTATION.md`); do not change it after seeing results. The table
generator writes `table5_head_to_head`, `table6_ablations`, `tableS1_tcp` and
`tableS2_clean10` (`.tex` and raw `.csv`). Copy
`table5_head_to_head.tex` and `table6_ablations.tex` into `papers/paper1/tables/`,
and `tableS1_tcp.tex` and `tableS2_clean10.tex` into
`papers/paper1/supplement/tables/`. `stats_tests.py` now handles one-sided tests
with degenerate (zero-variance) groups through Fisher's exact test, writes
`diff_ci95_lo`/`diff_ci95_hi`, and takes `--tost-margin-frac` for the TOST
equivalence test used by rule 4.

The per-row P scores come from the `scores` group (`--extendedCsv=1` adds a
`score` column; `--featureCsv` writes `<prefix>_scores_features/<scenario>.csv`).
The supplement histogram reads them.

## 11. Paper 1 round-4 campaign (seeds 1201-1230, paired with round 3)

Added for the reframing of paper 1 as a controlled closed-loop evaluation. Same seed
block as round 3 on purpose, so every round-4 cell is paired seed by seed with the
round-3 cells (common random numbers). No simulator code changed in round 4, so the
binary is the round-3 one and gate 9 still applies. scikit-learn must be installed
in the container first (§2.1):

```bash
apt-get update && apt-get install -y python3-sklearn   # 1.4.1.post1, matches §2.1
```

**Forest without `share_of_total`.** Same data, seeds and settings as the
adversarial model (§6 step 3), with the feature removed:

```bash
python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv \
    --features pkt_rate,byte_rate,mean_pkt_size,std_pkt_size,iat_mean,iat_cv,burstiness,dst_port_entropy \
    --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 \
    --out results/p1/ids_model_adv_noshare.txt --golden results/p1/ids_model_adv_noshare_golden.csv
#    expected: test confusion [[19411 0] [0 2648]], threshold_low = 0.039847
python3 tools/test_model_roundtrip.py --model results/p1/ids_model_adv_noshare.txt \
    --golden results/p1/ids_model_adv_noshare_golden.csv \
    --scorer ./build/scratch/labs/ns3-dev-ids_score_tool-default    # 22,059/22,059 rows
```

Retraining the standard adversarial model with the same command (without
`--features`) reproduces `ids_model_adv.txt` byte for byte.

**Run.** Three groups, separate files, run in parallel:

```bash
for g in noshare size fill; do GROUP=$g bash tools/run_p1_round4.sh & done; wait
```

| Group | Cells | Content |
|---|---:|---|
| noshare | 19 | no-share model: P, P-abl (lambda = 1), IP-keyed B2 (lambda = 1) on evade, split15, flash, finplain, finevade; P and P-abl (lambda = 1) on the TCP flash crowd and TCP attack in crowd |
| size | 20 | split15 and split30 with `--evadeSize=1`: B0, FQ, B1-agg-RL, B2 (lambda = 1, both keys), P (both keys), P-abl (lambda = 1), B1-2L, P (no share) |
| fill | 13 | fixed lambda = 1 cells of split15/split30 under both keys, evade under the IP key, and (IP, port)-key B2, B3-cl, P on split30 |

That is 52 cells x 30 seeds = 1,560 runs (prefixes `r4ns_`, `r4nst_`, `r4sz_`, `r4f_`).

**Attack-window metrics, tables, prose numbers, figure.**

```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round4_{noshare,size,fill}_timeseries.csv \
    --out results/p1/lab7_round4_attackwindow.csv
# round-3 attack-window file must be regenerated too (new column aw_legit_delay_bw_ms)
python3 tools/make_round3_tables.py --tables all --outdir results/p1   # round-3 + round-4 rows
python3 tools/p1_prose_numbers_r4.py > results/p1/p1_prose_numbers_r4.txt   # paired in-text statistics
python3 tools/plot_fig7.py                                             # main-paper granularity map
```

Copy the `.tex` tables as in §10 (`tableS1_tcp.tex` is now input by the main paper
from `papers/paper1/supplement/tables/`) and `results/p1/fig7_granularity_map.pdf`
to `papers/paper1/figs/`. Tables now print the byte-weighted attack-window delay
(`aw_legit_delay_bw_ms`) and the mean +- CI of the seed-matched per-seed CDR;
`stats_tests.py --paired` gives the seed-matched contrasts. The round-3 decision
rules are not recomputed: `p1_round3_decision.py` stays frozen.

---

## 12. Paper 1 round-5 cells

Round 5 runs 8 reviewer-requested cells on the decisive seed block (1201--1230,
paired with rounds 3 and 4): IP-key no-share evaluations on split+mimicry 15$\times$4,
TCP flash crowd and plain attack with B2 ($\lambda = 1$), and baseline completions on
split+mimicry 30$\times$2 (B0, FQ, B1-agg-RL, and B1-2L). 8 cells $\times$ 30 seeds = 240 runs
(prefixes `r5_` and `r5t_`).

**Run (container, ns-3 root):**
```bash
GROUP=cells bash tools/run_p1_round5.sh
```

**Attack-window metrics, tables, prose numbers:**
```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round5_cells_timeseries.csv \
    --out results/p1/lab7_round5_attackwindow.csv
python3 tools/make_round3_tables.py --tables all --outdir results/p1
python3 tools/p1_prose_numbers_r4.py > results/p1/p1_prose_numbers_r4.txt
python3 tools/plot_fig7.py
```

Copy `results/p1/table5_head_to_head.tex` and `results/p1/table6_ablations.tex` to
`papers/paper1/tables/`, and `results/p1/tableS1_tcp.tex` to `papers/paper1/supplement/tables/`.
The figure `results/p1/fig7_granularity_map.pdf` is unchanged by round-5 additions.


## 13. Paper 1 round 6: fresh-block confirmation and forest replicates (seeds 1301-1330)

Rounds 4 and 5 were designed after the round-3 results and run on seeds 1201-1230. Round 6 repeats their
key cells on seeds 1301-1330 (no earlier analysis used this block) and measures how much the results depend
on the forest's random seed. No simulator code changed; gate 9 still applies.

**Replicate forests.** Same data and settings as the primary forests, `random_state` 2-11, with and without
`share_of_total` (20 models in `results/p1/replicates/`, training logs next to them):

```bash
NS=pkt_rate,byte_rate,mean_pkt_size,std_pkt_size,iat_mean,iat_cv,burstiness,dst_port_entropy
for k in 2 3 4 5 6 7 8 9 10 11; do
  python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv --train-seeds 101-120,201-212 \
      --test-seeds 121-130,213-215 --random-state $k --out results/p1/replicates/ids_model_adv_rs$k.txt \
      --golden /tmp/g_rs$k.csv > results/p1/replicates/train_adv_rs$k.log
  python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv --features $NS \
      --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 --random-state $k \
      --out results/p1/replicates/ids_model_adv_noshare_rs$k.txt --golden /tmp/gn_rs$k.csv \
      > results/p1/replicates/train_noshare_rs$k.log
done
#   every model: test confusion [[19411 0] [0 2648]]; threshold_low ranges 0.020-0.069
```

**Run** (12 jobs; 7 in parallel took about 3.5 hours on 8 cores):

```bash
(echo "confirm2 0"; echo "confirm1 0"; for k in 2 3 4 5 6 7 8 9 10 11; do echo "reps $k"; done) | \
  xargs -P 7 -L 1 bash -c 'if [ "$0" = reps ]; then GROUP=reps K=$1 bash tools/run_p1_round6.sh; \
                            else GROUP=$0 bash tools/run_p1_round6.sh; fi'
```

That is 56 confirmation cells (1,680 runs) and 10 replicate cells per k (3,000 runs).

**Analysis and tables.**

```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round6_confirm1_timeseries.csv \
    results/p1/lab7_round6_confirm2_timeseries.csv results/p1/lab7_round6_reps_k*_timeseries.csv \
    --out results/p1/lab7_round6_attackwindow.csv
python3 tools/p1_round6_analysis.py > results/p1/p1_round6_analysis.txt
cp results/p1/table7_forest_replicates.tex papers/paper1/tables/
cp results/p1/tableS3_round6_confirm.tex papers/paper1/supplement/tables/
python3 tools/p1_prose_numbers.py > results/p1/p1_prose_numbers.txt   # now also paired within the revision block
```

The rule-1 re-analysis with paired per-seed CDR quoted in Section VI-I is not part of the frozen decision
script: `python3 tools/p1_rule1_paired.py > results/p1/p1_rule1_paired.txt` applies the frozen script's logic
with a seed-matched CDR and a paired non-inferiority test, for each comparator choice.

---

## 14. Paper 1 round 7 (seeds 1401-1430)

Round 7 answers the review panel after round 6: host-fair queueing and more aggregate and per-source
baselines, the 80-user crowd, a 10 Mb/s victim link, out-of-grid attacks, TCP users, a per-window scoring
profile and a real-trace transfer test. 276 cells x 30 seeds = 8,280 runs on a block no earlier analysis
used. The cells and decision rules R7-1 to R7-5 are fixed in `docs/plans/2026-10-22-p1-round7.md`, committed
before any run; the post hoc addendum R7-6 (fair queueing at the victim link, 11 cells x 30 seeds = 330 runs,
same seeds) is `docs/plans/2026-10-25-p1-round7-addendum-r7-6.md`. Do not change either after seeing results.
Main-paper numbers all come from this block; rounds 3-6 are kept for confirmation in the supplement.

**Build and gates** (round 7 changed `labs/`: FQ-host, hashlimit, wrapper qdisc, `--serverQdisc`, new
detector options). scikit-learn must be present for gate 14 (§2.1, §11):

```bash
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
cmake --build cmake-cache --target scratch_labs_ids_score_tool -j 4
GATE9=1 bash tools/verify_lab7.sh      # gates 1-22; gate 9 ties the defaults to paper 1's Stage B, C+D and RQ5
```

Gates 15-22 are the round-7 ones: new flags at their defaults change nothing (15), hashlimit at 1 Gbps is a
no-op (16), FQ-host equals FQ with one flow per host (17), the wrapper at lambda = 0 is plain FQ (18), the new
CSV columns exist (19), 100 and 200 attackers run (20), invalid flags are rejected (21) and `--serverQdisc`
acts on the Server1 link (22). Round 7 also needs the forests of §6 step 3, §11 and §13
(`results/p1/ids_model_adv.txt`, `ids_model_adv_noshare.txt`, `results/p1/replicates/ids_model_adv_rs{2,10}.txt`);
the runner stops if one is missing.

**Run.** One process per group, 11 groups; each writes its own
`results/p1/lab7_round7_<group>_{summary,timeseries}.csv`, so they run in parallel:

```bash
# slowest first: ood1, ood2 and crowd80; cap parallelism at the number of cores
printf '%s\n' ood1 ood2 crowd80 agg queue combo refs victim thr tcp profile | \
  xargs -P 6 -I{} env GROUP={} bash tools/run_p1_round7.sh
```

`LIST=1 GROUP=<g> bash tools/run_p1_round7.sh` prints the cells of a group (`<label>` and its arguments)
without running and without needing the binary. The runner resumes (`RESUME=1`) and must not be edited while
it runs (§10).

| Group | Cells | Content |
|---|---:|---|
| refs | 49 | base none + six S6 scenarios x {None, FQ-CoDel, Flag-all, Policer, Forest, Two-level, Two-level+loop, Two-level (IP,port)} |
| agg | 30 | S6 x {Blackhole, Policer-sig, Hashlimit-1M, Hashlimit-4M, trigger-gated Hashlimit} |
| queue | 24 | S6 x {FQ-host, CoDel, FQ (no AQM), None (10240p)} |
| combo | 18 | S6 x {FQ+Forest, FQ+Two-level, FQ+Two-level+loop} |
| ood1, ood2 | 45 each | ood1-5 and ood6-10 x 7 designs, plus Two-level with forests rs2 and rs10 |
| crowd80 | 27 | 80-user crowd: flash, plain and evading attack x 9 designs |
| victim | 18 | `--serverRate=10Mbps` x {evade, split15, finplain} x 6 designs |
| thr | 12 | S6 x {Two-level-bytes, Two-level @1000} |
| tcp | 5 | split15 with `--legitTransport=tcp` x 5 designs |
| profile | 3 | `--profile=1` on finevade80, split15, ood8 with Two-level+loop |

That is 276 cells = 8,280 runs (labels `r7_`, `r7v_` victim, `r7t_` TCP, `r7p_` profile).

**Addendum R7-6 (group `victim2`, 11 cells = 330 runs, labels `r7w_`).** Fair queueing on the 10 Mb/s Server1
link (`--serverQdisc=fq|fqhost`). Launch it only after the addendum is committed, and with a separate prefix
so that its summary does not match the `lab7_round7_*` globs of the scripts below (`p1_round7_analysis.py`
expects exactly 276 cells and stops otherwise):

```bash
GROUP=victim2 PREFIX_BASE=results/p1/lab7_round7w bash tools/run_p1_round7.sh
# -> results/p1/lab7_round7w_victim2_{summary,timeseries}.csv
```

The runs are done (330 runs). Analysis of the `r7w_` cells (rule R7-6, descriptive block, structural check):

```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round7w_victim2_timeseries.csv \
    --out results/p1/lab7_round7w_attackwindow.csv
python3 tools/p1_round7_r76.py --tex-out results/p1/tableS_r76.tex > results/p1/p1_round7_r76.txt   # R7-6: PASS, 3/3
```

The victim link runs ns-3's default FQ-CoDel, so `--serverQdisc=fq` equals `none` (the `r7w_*_sfq` cells match
`r7v_*_none`); only `fqhost` is new. Copy `results/p1/tableS_r76.tex` to `papers/paper1/supplement/tables/`.

**Addendum R7-7 (group `victim3`, 3 cells = 90 runs, labels `r7x_`).** Host-fair FQ on both the core and the
10 Mb/s Server1 link. Pre-registered in `docs/plans/2026-10-26-p1-round7-addendum-r7-7.md`; launch only after it
is committed, again with a separate prefix:

```bash
PREFIX_BASE=results/p1/lab7_round7x GROUP=victim3 bash tools/run_p1_round7.sh
# -> results/p1/lab7_round7x_victim3_{summary,timeseries}.csv
python3 tools/attack_window_metrics.py results/p1/lab7_round7x_victim3_timeseries.csv \
    --out results/p1/lab7_round7x_attackwindow.csv
python3 tools/p1_round7_r77.py --tex-out results/p1/tableS_r77.tex > results/p1/p1_round7_r77.txt   # R7-7: PASS, 2/3
```

Copy `results/p1/tableS_r77.tex` to `papers/paper1/supplement/tables/`.

**Post-audit addendum `thrip` (group `thrip`, 6 cells = 180 runs, labels `r7y_`).** Re-runs `Two-level-bytes` across
the six main scenarios of Table 2 with `--decisionKey=srcip` (default prefix `results/p1/lab7_round7y`):

```bash
GROUP=thrip bash tools/run_p1_round7.sh
# -> results/p1/lab7_round7y_thrip_{summary,timeseries}.csv
python3 tools/attack_window_metrics.py results/p1/lab7_round7y_thrip_timeseries.csv \
    --out results/p1/lab7_round7y_attackwindow.csv
```

**Attack-window metrics, analysis, contrasts, tables, figures.** Round 6's files
(`lab7_round6_*_summary.csv`, `lab7_round6_attackwindow.csv`, §13) must exist: rule R7-5 compares the two blocks.

```bash
python3 tools/attack_window_metrics.py results/p1/lab7_round7_*_timeseries.csv \
    --out results/p1/lab7_round7_attackwindow.csv
python3 tools/p1_round7_analysis.py > results/p1/p1_round7_analysis.txt   # also writes p1_round7_cells.csv (282 cells), p1_round7_rules.txt
python3 tools/p1_round7_contrasts.py > results/p1/p1_round7_contrasts.txt # paired contrasts & BCa bootstrap checks
python3 tools/p1_round7_holm.py > results/p1/p1_round7_holm.txt             # Holm over 98 confirmatory contrasts: 86 survive at 0.05
python3 tools/make_round7_tables.py                                       # results/p1/p1_round7_cells.csv -> results/p1
python3 tools/plot_fig7.py --outdir results/p1                            # fig7_granularity_map.{pdf,png}
python3 tools/plot_fig8_victim.py --outdir results/p1
python3 tools/plot_fig9_loss_location.py --outdir results/p1
python3 tools/plot_fig10_timeseries.py --from-reduced --outdir results/p1
python3 tools/plot_fig11_crowd.py --outdir results/p1
python3 tools/plot_fig12_ood.py --outdir results/p1
python3 tools/plot_fig13_bccc.py --outdir results/p1
```

`plot_fig7.py` and its companion Round-7 figure scripts write to `papers/paper1/figs` by default, which the container
does not mount, hence `--outdir`. Copy `results/p1/table_r7_{matrix,ood,crowd_victim}.tex` to `papers/paper1/tables/`,
the generated `fig7`–`fig13` PDFs to `papers/paper1/figs/`, and `results/p1/tableS_r7_{full,profile}.tex` to
`papers/paper1/supplement/tables/`.

**T1: real-trace transfer test (BCCC-cPacket-Cloud-DDoS-2024).** The dataset is external and not committed
(AWS Traffic Mirroring pcaps plus per-flow CSVs; we used Monday 18 and Tuesday 19 December 2023). It is
published by the Behaviour-Centric Cybersecurity Center (BCCC) at York University; download the pcap archives
(`Monday.zip`, `Tuesday.zip`) and the flow CSVs (`Monday_18_Dec_2023.csv`, `Tuesday_19_Dec_2023.csv`) from the
dataset page, and check the URL and licence at the source (we have not pinned them here). Our local copy is in
`NS3_data/bccc2024/`. The feature CSVs are made on the host: `tools/pcap_features.py` computes the nine
simulator features per window and (IP, port) key straight from the zip, and `tools/bccc_label.py` adds the
BCCC label from the flow CSV (BCCC labels follow the attack interval, not the host). They are then copied into
the container and scored with the C++ scorer:

```bash
python3 tools/pcap_features.py --zip Monday.zip --out monday_in.csv --dst-net 10.0.0.0/8 --src-not-net 10.0.0.0/8
python3 tools/bccc_label.py --features monday_in.csv --flows Monday_18_Dec_2023.csv --out monday_lab.csv
#   the same for Tuesday.zip and Tuesday_19_Dec_2023.csv -> tuesday_in.csv, tuesday_lab.csv
docker exec ns3_container mkdir -p /tmp/repro/bccc
docker cp monday_lab.csv  ns3_container:/tmp/repro/bccc/
docker cp tuesday_lab.csv ns3_container:/tmp/repro/bccc/
# in the container, from the ns-3 root:
python3 tools/bccc_score.py --features /tmp/repro/bccc/monday_lab.csv /tmp/repro/bccc/tuesday_lab.csv \
    --models results/p1/ids_model_adv.txt results/p1/ids_model_adv_noshare.txt \
    --train results/p1/lab7_train_features.csv \
    --score-tool build/scratch/labs/ns3-dev-ids_score_tool-default --out-prefix results/p1/bccc_t1
```

It writes `bccc_t1_{summary.csv,summary.txt,features.csv}` and `tableS_bccc.tex` next to the prefix; copy
`tableS_bccc.tex` to `papers/paper1/supplement/tables/`. The paper's numbers are 519,376 rows in 56,366
windows. The `--dst-net` and `--src-not-net` values above are the example in the tool's docstring; the filter
arguments used for the committed feature files were not recorded (`*.members.csv` only lists pcap members
that failed to decode), so check the row and window counts against `tableS_bccc.tex`.
`tools/test_pcap_features.py` and `tools/validate_pcap_features.py` check the extractor against the C++ one.

**Why the forest misses the 6-host floods (supplement section S-OOD).**

```bash
python3 tools/p1_ood_paths.py      # simulates the four floods (seeds 1401-1405, --defense=none), then analyses
#   or reuse a feature file: python3 tools/p1_ood_paths.py --features results/p1/p1_ood_paths_features.csv
```

It writes `results/p1/p1_ood_paths.txt` and `results/p1/tableS_ood_paths.tex` (copy the latter to
`papers/paper1/supplement/tables/`) and checks its Python scorer against the C++ one.

**Training log of the primary forest.** The log of the run that produced `results/p1/ids_model_adv.txt`
(test confusion `[[19411 0] [0 2648]]`, quoted in the paper) was not kept. On 2026-10-25 the training was rerun
in `ns3_container` with the §6 step 3 settings, writing the model to `/tmp/ids_model_adv_retrain.txt`. The
retrained model is **byte-identical** to the committed one (`cmp` silent; md5
`3fccde19e440430957fcf474208e31d0` for both). The log is `results/p1/ids_model_adv_train.log` (52,809 training
rows, 22,059 test rows, `threshold_low` = 0.040000); its last two lines name the `/tmp` output files of that
rerun, not files in `results/p1`:

```bash
python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv \
    --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 \
    --out /tmp/ids_model_adv_retrain.txt --golden /tmp/ids_model_adv_retrain_golden.csv \
    > results/p1/ids_model_adv_train.log
cmp /tmp/ids_model_adv_retrain.txt results/p1/ids_model_adv.txt && echo identical
```

**Paper build.** The supplement reads the labels of the main paper (`xr`), so build the main paper first, then
the supplement (twice if the labels changed):

```bash
cd papers/paper1 && latexmk -pdf main.tex
cd supplement && latexmk -pdf supplement.tex
```
