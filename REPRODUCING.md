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
| 3. Full rerun | training data, both models, all campaign runs (§6, §14, §15), then level 1 | a built Lab 7 binary | many hours (see §6) |

The top summary table covers rounds 1–3; Round 7 main-paper tables, figures, and addenda (the primary dataset for `main.pdf`) are detailed in §14; round 8 (robustness checks) is in §15. Paper 2 (feedback-induced shift) has its own campaign and gates; see §8.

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

Not yet verified: a full rerun of all campaign runs (§6, §14, §15), and an image whose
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

---

## 15. Paper 1 round 8 (seeds 1501-1530)

Round 8 answers the review panel after round 7: victim-link capacity, attack duration, attack-start jitter,
10 legitimate users, forest replicates on the 10 Mb/s victim link, more out-of-grid attacks, a FlowSpec-style
rule and TCP users. 262 cells x 30 seeds = 7,860 runs on a block no earlier analysis used. The cells and
decision rules are fixed in `docs/plans/2026-12-02-p1-round8.md`, committed before any run (commit 4542af8).
Do not change them after seeing results.

**What changed in `labs/`.** `labs/lab7_closed_loop_ids.cc` gained `--attackJitter=<s>` (RNG stream 7000, drawn
once per attacking node) and the defense `flowspec`. `labs/ids/mitigation-actuator.{h,cc}` gained the FlowSpec
rule. With default flags the binary's output is byte-identical to round 7 (checked against round-7 seed 1401,
row `r7_split15_none`). `tools/attack_window_metrics.py` gained `--win-hi` (default 18; the default output is
unchanged).

**Build.** In `/workspace/ns-3-allinone/ns-3-dev` of `ns3_container`:

```bash
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
```

**Forests.** The runner stops if a model is missing: `results/p1/ids_model_adv.txt`,
`results/p1/ids_model_adv_noshare.txt` and the replicate forests `results/p1/replicates/ids_model_adv_rs2.txt`
to `ids_model_adv_rs11.txt` (training in §13).

**Run.** One process per group, 10 groups; each writes its own
`results/p1/lab7_round8_<group>_{summary,timeseries}.csv`:

```bash
GROUP=<group> bash tools/run_p1_round8.sh
#   <group> = victimcap duration8 duration30 duration60 jitter users replicates oog flowspec tcp
LIST=1 GROUP=<group> bash tools/run_p1_round8.sh   # prints the cells without running; no binary needed
```

Other env vars: `SEEDS=30`, `SEED_BASE=1500`, `PREFIX_BASE=results/p1/lab7_round8`, `SIMTIME=40`, `RESUME=1`
(resumes without repeating finished `(scenario, seed)` pairs). Do not edit the script while it runs (§10).
Running all 10 groups in parallel took about 3 hours on the author's 16 GB machine; memory ran low, so run
fewer groups at a time on smaller machines.

| Group | Cells | Content |
|---|---:|---|
| victimcap | 54 | `--serverRate` 5, 10, 20 Mb/s x (base, flash) none, and {evade, split15, oog40, finplain} x {none, pablip, b2ip, fqhost + `--serverQdisc=fqhost`} |
| duration8, duration30, duration60 | 32 each | `--attackStop` 18, 40, 70 (simTime 40, 62, 92): base, flash none, and 5 attacks x {none, fq, fqhost, b2ip, pablip, pip} |
| jitter | 25 | `--attackJitter=2` x 5 attacks x {none, fq, fqhost, b2ip, pablip} |
| users | 16 | `--numClients=10`: base none, and {evade, dist, split15} x {none, fq, fqhost, b2ip, pablip} |
| replicates | 30 | 10 Mb/s victim link x {evade, split15, finplain} x pablip with forests rs2..rs11 |
| oog | 10 | {oog40p, oog50p} x {none, fqhost, hl1, b2ip, pablip} |
| flowspec | 9 | six scenarios x flowspec, and 10 Mb/s victim link x {evade, split15, finplain} x flowspec |
| tcp | 22 | `--legitTransport=tcp`: base, flash none, and {evade, dist, split15, finplain} x {none, fq, fqhost, b2ip, pablip} |

**Analysis.**

```bash
python3 tools/p1_round8_analysis.py > results/p1/p1_round8_analysis.txt
```

It writes `results/p1/p1_round8_cells.csv`, `p1_round8_rules.txt`, `p1_round8_holm.txt`,
`p1_round8_tost_r75.txt` and the supplement tables `tableS_r8_victimcap.tex`, `tableS_r8_robust.tex` and
`tableS_r8_misc.tex`.

---

## 16. Paper 1 round 9 (seeds 1601-1630)

Round 9 answers the review panel after round 8: synchronized attacker starts, signature baselines on the
many-host cells, the FQ-host bucket count and TCP users. 135 cells x 30 seeds = 4,050 runs on a block no earlier
analysis used. The cells and decision rules (R9-1 to R9-6) are fixed in `docs/plans/2026-12-03-p1-round9.md`,
committed before any run (commit 93d06aa). No pilot ran on the block. Do not change them after seeing results.

**What changed in `labs/`.** `labs/lab7_closed_loop_ids.cc` gained `--fqFlows=<n>` (FqCoDel Flows; default 1024).
With default flags the binary's output is byte-identical to round 8 (harness check: seed 1501, 2 runs). A smoke
test on seed 9001 (54 runs) was discarded. Neither is in any analysis.

**Build.** In `/workspace/ns-3-allinone/ns-3-dev` of `ns3_container`:

```bash
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
```

**Run.** One process per group, 4 groups; each writes its own
`results/p1/lab7_round9_<group>_{summary,timeseries}.csv`:

```bash
GROUP=<group> bash tools/run_p1_round9.sh
#   <group> = jit sync ingrid tcp
```

| Group | Cells | Content |
|---|---:|---|
| jit | 37 | attacker start jitter 2 s: base none, and {dist, oog40p, oog50p, oog40} x {none, fq, fqhost, fqhost64k, hl1, aggsig, flowspec, b2ip, pablip} |
| sync | 36 | the same nine designs on the four scenarios, no jitter |
| ingrid | 45 | jitter: flash crowd, evade, split15, finplain, finevade x nine designs |
| tcp | 17 | jitter and `--legitTransport=tcp`: base none, and {dist, oog40p} x {none, fq, fqhost, hl1, aggsig, flowspec, b2ip, pablip} |

**Analysis.**

```bash
python3 tools/p1_round9_analysis.py > results/p1/p1_round9_analysis.txt
```

It writes `results/p1/p1_round9_cells.csv`, `p1_round9_rules.txt`, `p1_round9_holm.txt` and the supplement tables
`tableS_r9_jit.tex`, `tableS_r9_sync.tex`, `tableS_r9_ingrid.tex` and `tableS_r9_tcp.tex`.

Without the time series (they are not committed), the same outputs come from the committed attack-window file:

```bash
python3 tools/p1_round9_analysis.py --aw-csv results/p1/lab7_round9_attackwindow.csv > results/p1/p1_round9_analysis.txt
```

## 17. Paper 1 round 10 (seeds 1701-1730)

Plan, rules and cells: `docs/plans/2026-12-03-p1-round10.md` (committed in 8933d27 before any run on the block; no
pilot). Harness flag added for this round: `--flowspecAnyPort=1` (FlowSpec-any; default 0 is byte-identical to
round 8 on seed 1501). 438 cells x 30 seeds = 13,140 runs.

**Runs.** As for round 9 (build first), one group per process (8 groups):

```bash
for g in spread reps phase long crowd victim matrix ood; do GROUP=$g bash tools/run_p1_round10.sh; done
```

Each group writes `results/p1/lab7_round10_<group>_{summary,timeseries}.csv` and a log ending in
`[r10:<group>] DONE`.

**Analysis and tables.**

```bash
python3 tools/p1_round10_analysis.py > results/p1/p1_round10_analysis.txt      # from the time series
python3 tools/p1_round10_analysis.py --aw-csv results/p1/lab7_round10_attackwindow.csv   # from committed files only
python3 tools/p1_round10_tables.py
```

The analysis writes `p1_round10_cells.csv`, `p1_round10_rules.txt`, `p1_round10_holm.txt` (362 contrasts),
`p1_round10_onset.csv` (time series only) and `lab7_round10_attackwindow.csv`. R10-6 reads the round-7 attack-window
files `lab7_round7_attackwindow.csv` and `lab7_round7_addenda_attackwindow.csv`. Both modes give identical cells,
Holm results and verdicts. The table script writes `papers/paper1/tables/table_r10_*.tex` and
`papers/paper1/supplement/tables/tableS_r10_*.tex`.

## 18. Paper 1 round 11 / campaign 11 (seeds 1801-1830)

Plan: `docs/plans/2026-12-03-p1-round11.md` (sections 0-4 committed in c61213f before any run; addendum R11-4, section 5,
committed in 7efc3b7 after the R11-1..R11-3 results and before any udistz run). Runner: `tools/run_p1_round11.sh`
(no harness change). 183 cells + 19 addendum cells, 6,060 runs, none failed.

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
for g in core1 core2 reps users1 users2; do
  GROUP=$g bash tools/run_p1_round11.sh > results/p1/lab7_round11_$g.log 2>&1 &
done; wait
# addendum R11-4, split by seed into six processes (same cells, different file prefixes)
for i in 0 1 2 3 4 5; do
  GROUP=users3 SEED_BASE=$((1800+5*i)) SEEDS=5 PREFIX_BASE=results/p1/lab7_round11_p$i     bash tools/run_p1_round11.sh > results/p1/lab7_round11_p${i}_users3.log 2>&1 &
done; wait
```

Analysis and tables (host):

```bash
python tools/p1_round11_analysis.py > results/p1/p1_round11_analysis.txt   # from the time series (also onset)
python tools/p1_round11_analysis.py --aw-csv results/p1/lab7_round11_attackwindow.csv --out-dir /tmp/r11
python tools/p1_round11_tables.py
```

The `--aw-csv` run reproduces `p1_round11_cells.csv`, `p1_round11_holm.txt` and every rule verdict byte for byte from
committed files; onset (`p1_round11_onset.csv`, seed-bootstrap CIs) needs the per-run time series, which are not
committed and are regenerated by the runner from the recorded seeds.

## 19. Paper 1 campaign 12 (seeds 1901-1930)

Plan: `docs/plans/2026-12-03-p1-round12.md`, committed with the runner `tools/run_p1_round12.sh` and the harness flag
`--flowspecDelay` (default 0, byte-identical with campaign 11) in 7f4852b before any run. 384 cells, 11,520 runs, none
failed. Six groups (a3, a80a, a80b, load1, load2, reps) were split mid-campaign by seed block with
`scratch/r12_rebalance.sh`; the helpers write `results/p1/lab7_round12_s2_*` and `_s3_*` with the same runner and cells.

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev (rebuild first: the harness changed)
for g in a3 a80a a80b reps load1 load2 victim ramp trig80 delay; do
  GROUP=$g bash tools/run_p1_round12.sh > results/p1/lab7_round12_$g.log 2>&1 &
done; wait
```

Analysis and tables (host):

```bash
python tools/p1_round12_analysis.py                       # from the time series (also onset)
python tools/p1_round12_analysis.py --aw-csv results/p1/lab7_round12_attackwindow.csv --out-dir /tmp/r12
python tools/p1_round12_tables.py
```

The `--aw-csv` run reproduces `p1_round12_cells.csv`, `p1_round12_holm.txt` and `p1_round12_rules.txt` (all but its
onset block) byte for byte from committed files; onset needs the per-run time series, regenerated by the runner from the recorded seeds.

## 20. Paper 1 campaign 13 (seeds 2001-2030)

Plan: `docs/plans/2026-12-04-p1-round13.md`, committed in 0e58f36 before any run, with the runner `tools/run_p1_round13.sh`.
244 cells, 7,320 runs. New harness flags in `labs/lab7_closed_loop_ids.cc`: `--legitSizeMix`, `--attackSizeMix`,
`--actDelay`, `--flowspecHold` and `--innerQdisc=fqhost` (with the flowspec defense); at their defaults the output is
byte-identical with campaign 12. Six groups: `mix1`, `mix2`, `udp`, `spread`, `delay`, `long`. Options: `SEED_BASE`
(default 2000), `SEEDS` (30), `PREFIX_BASE` (`results/p1/lab7_round13`); `LIST=1` prints the cells without running. `mix1` and `udp` were
run as two seed blocks, the second with `PREFIX_BASE=results/p1/lab7_round13_s2_`.

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev (rebuild first: the harness changed)
for g in mix2 spread delay long; do
  GROUP=$g bash tools/run_p1_round13.sh > results/p1/lab7_round13_$g.log 2>&1 &
done
# mix1 and udp ran as two seed blocks: 2001-2015 under the default prefix, 2016-2030 under ..._s2
for g in mix1 udp; do
  GROUP=$g SEEDS=15 SEED_BASE=2000 bash tools/run_p1_round13.sh > results/p1/lab7_round13_$g.log 2>&1 &
  GROUP=$g SEEDS=15 SEED_BASE=2015 PREFIX_BASE=results/p1/lab7_round13_s2 \
    bash tools/run_p1_round13.sh > results/p1/lab7_round13_s2_$g.log 2>&1 &
done; wait
```

Analysis and tables (host):

```bash
python tools/p1_round13_analysis.py                       # from the time series
python tools/p1_round13_analysis.py --aw-csv results/p1/lab7_round13_attackwindow.csv --out-dir /tmp/r13
python tools/p1_round13_tables.py
python tools/p1_round10_ablation_table.py                 # supplement/tables/tableS_r10_ablations.tex from results/p1/p1_round10_cells.csv
```

The `--aw-csv` run reproduces `p1_round13_cells.csv`, `p1_round13_holm.txt` and `p1_round13_rules.txt` byte for byte
(verified) from committed files. `p1_round13_tables.py` writes `papers/paper1/tables/table_r13_main.tex` and
`table_r13_delay.tex` and the supplement tables `tableS_r13_long.tex` and `tableS_r13_cells.tex`.

## 21. Paper 1 campaign 14 (seeds 2101-2130)

Plan: `docs/plans/2026-12-04-p1-round14.md`, committed in d44ba87 before any run, with the runner `tools/run_p1_round14.sh`
and the analysis `tools/p1_round14_analysis.py`. 290 cells, 8,700 runs, none failed. One new measurement in
`labs/lab7_closed_loop_ids.cc` (application goodput of legitimate users, new last columns); every existing column is
byte-identical with campaign 13. Harness gate: `results/p1/verify_lab7_round14.log` (31 of 31). Three groups: `t`
(180 cells), `s` (67), `l` (43). Options: `SEED_BASE` (default 2100), `SEEDS` (30), `PREFIX_BASE`
(`results/p1/lab7_round14`); `LIST=1` prints the cells without running. Time series (about 55 MB) are not committed;
the runs regenerate them.

From scratch, one runner per group is enough; the results are seed-deterministic, so run order and splitting do not matter:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev (rebuild first: the harness changed)
for g in t s l; do
  GROUP=$g bash tools/run_p1_round14.sh > results/p1/lab7_round14_$g.log 2>&1 &
done; wait
```

How the campaign was actually launched. First, with `tools/run_p1_round14.sh` (each line a background runner; `_s2` etc.
are the helper prefixes `results/p1/lab7_round14_s2_<group>`):

```bash
GROUP=t SEEDS=8  SEED_BASE=2100 bash tools/run_p1_round14.sh                                        # prefix lab7_round14_t
GROUP=t SEEDS=8  SEED_BASE=2108 PREFIX_BASE=results/p1/lab7_round14_s2 bash tools/run_p1_round14.sh
GROUP=t SEEDS=7  SEED_BASE=2116 PREFIX_BASE=results/p1/lab7_round14_s3 bash tools/run_p1_round14.sh
GROUP=t SEEDS=7  SEED_BASE=2123 PREFIX_BASE=results/p1/lab7_round14_s4 bash tools/run_p1_round14.sh
GROUP=s SEEDS=15 SEED_BASE=2100 bash tools/run_p1_round14.sh
GROUP=s SEEDS=15 SEED_BASE=2115 PREFIX_BASE=results/p1/lab7_round14_s2 bash tools/run_p1_round14.sh
GROUP=l SEEDS=15 SEED_BASE=2100 bash tools/run_p1_round14.sh
GROUP=l SEEDS=15 SEED_BASE=2115 PREFIX_BASE=results/p1/lab7_round14_s2 bash tools/run_p1_round14.sh
```

Mid-campaign the four group-T runners were stopped after their current run and relaunched with
`tools/run_p1_round14_pop.sh` (a copy that adds `POP`, default `u v`; committed in c087abb before use): `POP=u` on the same
four prefixes (the resume logic skips stored runs) and `POP=v` on new prefixes `_s5` (seeds 2101-2108), `_s6`
(2109-2116), `_s7` (2117-2123), `_s8` (2124-2130):

```bash
POP=u GROUP=t SEEDS=8 SEED_BASE=2100 bash tools/run_p1_round14_pop.sh                               # also 2108/8 _s2, 2116/7 _s3, 2123/7 _s4
POP=v GROUP=t SEEDS=8 SEED_BASE=2100 PREFIX_BASE=results/p1/lab7_round14_s5 bash tools/run_p1_round14_pop.sh
POP=v GROUP=t SEEDS=8 SEED_BASE=2108 PREFIX_BASE=results/p1/lab7_round14_s6 bash tools/run_p1_round14_pop.sh
POP=v GROUP=t SEEDS=7 SEED_BASE=2116 PREFIX_BASE=results/p1/lab7_round14_s7 bash tools/run_p1_round14_pop.sh
POP=v GROUP=t SEEDS=7 SEED_BASE=2123 PREFIX_BASE=results/p1/lab7_round14_s8 bash tools/run_p1_round14_pop.sh
```

Later the `v` runners were split again with `tools/run_p1_round14_split.sh` (a further copy that adds `ALSO_DONE`, a list of
summary files whose (cell, seed) rows count as done; committed in 945b57c before use). Each old runner kept the first
half of its seed block, a new runner took the second half:

```bash
POP=v GROUP=t SEEDS=4 SEED_BASE=2100 PREFIX_BASE=results/p1/lab7_round14_s5  bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=4 SEED_BASE=2104 PREFIX_BASE=results/p1/lab7_round14_s9  ALSO_DONE=results/p1/lab7_round14_s5_t_summary.csv bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=4 SEED_BASE=2108 PREFIX_BASE=results/p1/lab7_round14_s6  bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=4 SEED_BASE=2112 PREFIX_BASE=results/p1/lab7_round14_s10 ALSO_DONE=results/p1/lab7_round14_s6_t_summary.csv bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=4 SEED_BASE=2116 PREFIX_BASE=results/p1/lab7_round14_s7  bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=3 SEED_BASE=2120 PREFIX_BASE=results/p1/lab7_round14_s11 ALSO_DONE=results/p1/lab7_round14_s7_t_summary.csv bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=4 SEED_BASE=2123 PREFIX_BASE=results/p1/lab7_round14_s8  bash tools/run_p1_round14_split.sh
POP=v GROUP=t SEEDS=3 SEED_BASE=2127 PREFIX_BASE=results/p1/lab7_round14_s12 ALSO_DONE=results/p1/lab7_round14_s8_t_summary.csv bash tools/run_p1_round14_split.sh
```

The cells and seeds are unchanged by the splits and no (cell, seed) run was executed twice.

Analysis and tables (host):

```bash
python tools/p1_round14_analysis.py                       # from the time series; writes results/p1/lab7_round14_attackwindow.csv,
                                                          # p1_round14_cells.csv, p1_round14_holm.txt, p1_round14_rules.txt, p1_round14_posthoc.txt
python tools/p1_round14_analysis.py --aw-csv results/p1/lab7_round14_attackwindow.csv --out-dir <dir> --prefix <dir>/none
python tools/p1_round14_tables.py
python tools/p1_round13_tables.py                         # now also writes supplement/tables/tableS_r13_main.tex and tableS_r13_delay.tex
```

The `--aw-csv` run (committed attack-window file) reproduces `p1_round14_cells.csv`, `p1_round14_holm.txt`,
`p1_round14_posthoc.txt` and every verdict of `p1_round14_rules.txt` byte for byte; only the descriptive "legitimate
packets dropped" lines of R14-4 print `nan`, because the drop counts are in the summary files, not in the attack-window
file. Results commit: bf84240.

## 22. Paper 1 campaign 15 (seeds 2201-2230)

Plan: `docs/plans/2026-12-05-p1-round15.md`, committed in a63a9ad before any run, with the runner `tools/run_p1_round15.sh`
and the analysis `tools/p1_round15_analysis.py`. 210 cells, 6,300 runs. New in `labs/lab7_closed_loop_ids.cc` and
`labs/ids/mitigation-actuator.{h,cc}`: `--defense=portacl` (a detector-free UDP port allow-list) and `--fqMaxSize`.
Harness gate: `results/p1/verify_lab7_round15.log` (31 of 31). Five groups: `d` (42 cells), `c` (53), `k` (48), `s` (41),
`p` (26). Options as in campaign 14 (`SEED_BASE` default 2200). Time series are not committed; the runs regenerate them.

Amendment A1 (plan section 9, d8726c9 and 2ffb7c5): the first group-S runner stopped at the 500-attacker cell because the
harness capped the attacker count at 250. The cap was raised to 2,000 for non-reactive attackers; above 250 attacker nodes
the attackers get /30 subnets and a second random-stream block. Runs with at most 250 attackers are byte-identical with the
unamended binary (`results/p1/verify_lab7_round15_amend1.log`); the gate re-run on the amended binary passes 31 of 31
(`results/p1/verify_lab7_round15_amend1_gate.log`). Rebuild before running.

From scratch, one runner per group is enough; the results are seed-deterministic, so run order and splitting do not matter:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev (rebuild first: the harness changed)
for g in d c k s p; do
  GROUP=$g bash tools/run_p1_round15.sh > results/p1/lab7_round15_$g.log 2>&1 &
done; wait
```

How the campaign was actually launched (`R=results/p1/lab7_round15`; each line a background runner):

```bash
GROUP=d SEEDS=15 SEED_BASE=2200 bash tools/run_p1_round15.sh                       # also c and k the same way
GROUP=d SEEDS=15 SEED_BASE=2215 PREFIX_BASE=${R}_s2 bash tools/run_p1_round15.sh    # also c and k
GROUP=s bash tools/run_p1_round15.sh
GROUP=p bash tools/run_p1_round15.sh
```

Groups D and S were later split across more cores with `tools/run_p1_round15_split.sh` (a copy that adds `ALSO_DONE`, a
list of summary files whose (cell, seed) rows count as done; committed in e3bc97b). Each split stopped the runners,
removed the time-series rows of the run each had been killed in (`python3 tools/p1_ts_prune_orphans.py <prefix>`, which
drops rows without a summary row and keeps a `.bak`; committed in e0276f3), and relaunched:

```bash
# first split
GROUP=d SEEDS=8  SEED_BASE=2200 bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=7  SEED_BASE=2208 PREFIX_BASE=${R}_s3 ALSO_DONE=${R}_d_summary.csv    bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=8  SEED_BASE=2215 PREFIX_BASE=${R}_s2 bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=7  SEED_BASE=2223 PREFIX_BASE=${R}_s4 ALSO_DONE=${R}_s2_d_summary.csv bash tools/run_p1_round15_split.sh
GROUP=s SEEDS=10 SEED_BASE=2200 bash tools/run_p1_round15_split.sh
GROUP=s SEEDS=10 SEED_BASE=2210 PREFIX_BASE=${R}_s5 ALSO_DONE=${R}_s_summary.csv    bash tools/run_p1_round15_split.sh
GROUP=s SEEDS=10 SEED_BASE=2220 PREFIX_BASE=${R}_s6 ALSO_DONE=${R}_s_summary.csv    bash tools/run_p1_round15_split.sh
# second split of D: six runners of five seeds, each with ALSO_DONE = the _d, _s2, _s3 and _s4 summaries
A="${R}_d_summary.csv ${R}_s2_d_summary.csv ${R}_s3_d_summary.csv ${R}_s4_d_summary.csv"
GROUP=d SEEDS=5 SEED_BASE=2200 ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=5 SEED_BASE=2205 PREFIX_BASE=${R}_s7  ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=5 SEED_BASE=2210 PREFIX_BASE=${R}_s8  ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=5 SEED_BASE=2215 PREFIX_BASE=${R}_s2  ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=5 SEED_BASE=2220 PREFIX_BASE=${R}_s9  ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
GROUP=d SEEDS=5 SEED_BASE=2225 PREFIX_BASE=${R}_s10 ALSO_DONE="$A" bash tools/run_p1_round15_split.sh
```

The cells and seeds are unchanged by the splits and no (cell, seed) run was executed twice (each pair has exactly one
summary row across all `lab7_round15_*_summary.csv` files, and every time-series (cell, seed) has a summary row).

Analysis and tables (host):

```bash
python tools/p1_round15_analysis.py                       # from the time series; writes results/p1/lab7_round15_attackwindow.csv,
                                                          # p1_round15_cells.csv, p1_round15_holm.txt, p1_round15_rules.txt
python tools/p1_round15_analysis.py --aw-csv results/p1/lab7_round15_attackwindow.csv --out-dir <dir> --prefix <dir>/none
python tools/p1_round15_tables.py
```

The `--aw-csv` run reproduces `p1_round15_holm.txt` byte for byte, and `p1_round15_cells.csv` and every line of
`p1_round15_rules.txt` except the "legit packets dropped" counts, which come from the summary files and print `nan` (or
an empty column). The two identity checks for Forest (`b2ip`) print "SKIPPED (incomplete)" because group K has no Forest
cell; the other 19 identity checks are identical on 30 of 30 seeds. Results commit: a0bb7fa.

## 23. Paper 1 campaign 16 (seeds 2301-2330)

Plan: `docs/plans/2026-12-05-p1-round16.md`, committed in 341601a before any run, with the runner `tools/run_p1_round16.sh`,
the dispatcher `tools/run_p1_round16_queue.sh` and the analysis `tools/p1_round16_analysis.py`. 116 cells, 3,480 runs.
Three groups: `t` (36 cells), `h` (16), `n` (64). One change in `labs/lab7_closed_loop_ids.cc`: the child FqCoDel behind a
policy (`--innerQdisc`) now takes `--fqFlows` (before, only the root FqCoDel of `--defense=fq|fq_host` did).

Harness check (before the runs): `bash tools/verify_lab7_round16_identity.sh` writes
`results/p1/verify_lab7_round16_identity.log` (seed 1901: default runs are byte-identical between the old and the new
binary; `--fqFlows=65536` changes the FS-any+FQ-host output). Gate: `GATE9=1 bash tools/verify_lab7.sh` writes
`results/p1/verify_lab7_round16.log` (31 of 31). Rebuild in the container first (Git Bash: prefix `MSYS_NO_PATHCONV=1`):

```bash
docker exec ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && ./ns3 build lab7_closed_loop_ids"
```

From scratch, the queue runs groups t, n, h, each in six 5-seed blocks (`SEED_BASE` 2300, 2305, ..., 2325; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round16_b<k>`), 8 jobs at a time. This is how the campaign was launched; wall time is about
12 h on 8 cores:

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round16_queue.sh > results/p1/lab7_round16_queue.log 2>&1 &"
```

One unsplit group can also be run alone (prefix `results/p1/lab7_round16_t`); `DRYRUN=1` lists the labels without running:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
GROUP=t bash tools/run_p1_round16.sh > results/p1/lab7_round16_t.log 2>&1
DRYRUN=1 GROUP=t bash tools/run_p1_round16.sh
```

Results are seed-deterministic, so run order and splitting do not matter. Integrity check: 3,480 summary rows, 116 cells x
30 seeds, no duplicate (scenario, seed) pair, and each runner log ends with `DONE`. Time series are not committed (about
28 MB); the runs regenerate them.

Analysis and tables (host):

```bash
python tools/p1_round16_analysis.py                       # globs results/p1/lab7_round16_*_summary.csv; writes
                                                          # results/p1/lab7_round16_attackwindow.csv, p1_round16_cells.csv,
                                                          # p1_round16_holm.txt, p1_round16_rules.txt
python tools/p1_round16_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round16_tables.py                         # papers/paper1/supplement/tables/tableS_r16_{tcp,hash,hosts,cells}.tex
```

Reproduction from the committed attack-window file (no time series needed):

```bash
python tools/p1_round16_analysis.py --prefix <empty dir>/none --aw-csv results/p1/lab7_round16_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduces `p1_round16_holm.txt` byte for byte, and `p1_round16_cells.csv` and every line of
`p1_round16_rules.txt` except the "legit packets dropped" counts, which come from the summary files and are n/a without
them. Verdicts (`results/p1/p1_round16_rules.txt`): R16-1 the per-source result is stated for the 1 s RTO only (at
`rto02buf250`, 30 s, W_s^0.02 = {fqhost}); R16-2 (a) FQ-host's fall with the number of hosts is not a hash-collision
artefact, (b) FQ-host is worse than no defence at 1000 hosts; R16-3 (a) holds, (b) not shown; R16-4 replicated. Holm
(corrected definition): 23 of 23 contrasts survive. Results commit: 7da88d8.

Post hoc (not registered, labelled as such): `python tools/p1_round15_holm_posthoc.py` writes
`results/p1/p1_round15_holm_posthoc.txt`, campaign 15's Holm family recomputed with the corrected definition (plan round16
section 7): 62 distinct contrasts, all survive. Committed in 55e0086.

## 24. Paper 1 campaign 17 (seeds 2401-2430)

Plan: `docs/plans/2026-12-06-p1-round17.md`, committed in 1da7a14 before any run, with the runner `tools/run_p1_round17.sh`,
the dispatcher `tools/run_p1_round17_queue.sh` and the analysis `tools/p1_round17_analysis.py`. 196 cells, 5,880 runs, all
exit 0. Four groups: `t` (36 cells), `c` (88), `s` (52), `x` (20). No change to `labs/lab7_closed_loop_ids.cc`: the binary is
the one gated for campaign 16 (`results/p1/verify_lab7_round16.log`, 31 of 31). The delayed-ACK timeout is set with ns-3's
own attribute syntax (`--ns3::TcpSocket::DelAckTimeout=40ms`); Two-level-pps-82 (`thrppsc`) and PPS-82 (`ppsaclc`) use the
existing `--ppsLevel2Low=82` and, for PPS-82, `--threshold=0`; the 3x scale uses `--coreRate=60Mbps --numClients=240
--queueMaxSize=3000p`.

From scratch, the queue runs groups t, c, s, x, each in six 5-seed blocks (`SEED_BASE` 2400, 2405, ..., 2425; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round17_b<k>`), 8 jobs at a time. This is how the campaign was launched:

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round17_queue.sh > results/p1/lab7_round17_queue.log 2>&1 &"
```

One unsplit group can also be run alone (prefix `results/p1/lab7_round17_t`); `DRYRUN=1` lists the labels without running:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
GROUP=t bash tools/run_p1_round17.sh > results/p1/lab7_round17_t.log 2>&1
DRYRUN=1 GROUP=t bash tools/run_p1_round17.sh
```

Results are seed-deterministic, so run order and splitting do not matter. Integrity check: 5,880 summary rows, 196 cells x
30 seeds, no duplicate (scenario, seed) pair, and each runner log ends with `DONE`. Time series are not committed; the runs
regenerate them.

Analysis and tables (host). The analysis runs once, after all 5,880 runs:

```bash
python tools/p1_round17_analysis.py                       # globs results/p1/lab7_round17_*_summary.csv; writes
                                                          # results/p1/lab7_round17_attackwindow.csv, p1_round17_cells.csv,
                                                          # p1_round17_holm.txt, p1_round17_rules.txt
python tools/p1_round17_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round17_tables.py                         # papers/paper1/supplement/tables/tableS_r17_{tcp,cal,shaped,scale,cells}.tex
```

Reproduction from the committed attack-window file (no time series needed):

```bash
python tools/p1_round17_analysis.py --prefix <empty dir>/none --aw-csv results/p1/lab7_round17_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduced `p1_round17_cells.csv`, `p1_round17_holm.txt` and `p1_round17_rules.txt` byte for byte.
Verdicts (`results/p1/p1_round17_rules.txt`): R17-1 (a) Two-level's 8 s win with TCP users holds under Linux-like TCP and
(b) a per-source detector wins 30 s and 120 s attacks, in both conditions (40 ms delayed ACK); R17-2 (a) Two-level-pps-82
matches the forest in 12 of 12 sets, (b) PPS-82 needs no trigger (12 of 12; identical CDR on every seed), (c) "only the
forest" not to be written (0 of 8); R17-3 per-source attribution survives on/off shaping (7 of 8 sets); R17-4 (i) the
layered stack and (ii) Two-level's 8 s win with TCP users hold at 3x scale, (iii) FQ-host's 8 s win with all-UDP users is
not shown. Holm (revised definition): 29 distinct contrasts, 20 dropped as identical to zero, 0 merged, 21 survive; R17-3
does not hold after Holm (its failed set's contrast stays in the family). Results commit: faa994b.

## 25. Paper 1 campaign 18 (seeds 2501-2530)

Plan: `docs/plans/2026-12-07-p1-round18.md`, committed in 7a3f0eb before any run, with the runner `tools/run_p1_round18.sh`,
the dispatcher `tools/run_p1_round18_queue.sh` and the analysis `tools/p1_round18_analysis.py`. 116 cells, 3,480 runs, all
exit 0. Three groups: `e` (72 cells), `m` (32), `r` (12). No change to `labs/lab7_closed_loop_ids.cc`: the binary is the one
gated for campaign 16 (`results/p1/verify_lab7_round16.log`, 31 of 31). New designs use existing flags: Hashlimit-463k
(`hlc`: `--defense=hashlimit --hlRate=463kbps`) and Two-level-pps-273 (`thrppsw`: `--ppsLevel2Low=273`); users with mixed
packet sizes use `--legitSizeMix=1` (populations `w` = `v` + mix, `x` = `u` + mix). Flag checks before the campaign used
seed 9001 (`tools/p1_calibrate_users_r18.sh`, `results/p1/calib_r18/`).

From scratch, the queue runs groups e, m, r, each in six 5-seed blocks (`SEED_BASE` 2500, 2505, ..., 2525; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round18_b<k>`), 8 jobs at a time:

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round18_queue.sh > results/p1/lab7_round18_queue.log 2>&1 &"
```

One unsplit group can also be run alone (prefix `results/p1/lab7_round18_e`); `DRYRUN=1` lists the labels without running:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
GROUP=e bash tools/run_p1_round18.sh > results/p1/lab7_round18_e.log 2>&1
DRYRUN=1 GROUP=e bash tools/run_p1_round18.sh
```

Results are seed-deterministic, so run order and splitting do not matter. Integrity check: 3,480 summary rows, 116 cells x
30 seeds, no duplicate (scenario, seed) pair, and each runner log ends with `DONE`.

Analysis and tables (host). The analysis runs once, after all 3,480 runs:

```bash
python tools/p1_round18_analysis.py                       # globs results/p1/lab7_round18_*_summary.csv; writes
                                                          # results/p1/lab7_round18_attackwindow.csv, p1_round18_cells.csv,
                                                          # p1_round18_holm.txt, p1_round18_rules.txt
python tools/p1_round18_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round18_tables.py                         # papers/paper1/supplement/tables/tableS_r18_{spread,mixed,crowds,onset,cells}.tex
```

Reproduction from the committed attack-window file (no time series needed):

```bash
python tools/p1_round18_analysis.py --prefix <empty dir>/none --aw-csv results/p1/lab7_round18_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduced `p1_round18_cells.csv`, `p1_round18_holm.txt` and `p1_round18_rules.txt` byte for byte.
Verdicts (`results/p1/p1_round18_rules.txt`): R18-1 (a) the calibrated threshold is not shown to survive spreading the flood
over 300 to 1,000 hosts (1 of 6 sets), (b) below its limit it is no defence (equal to None at n500 and n1000, both
populations); R18-2 campaign 17's copied-size result replicates (4 of 4 sets); R18-3 a per-source policer is not shown to
substitute for the threshold (0 of 4 sets non-inferior); R18-4 neither the 82 pps nor the recalibrated 273 pps threshold is
shown to stay in the winning set with mixed-size users (0 of 4 sets each); R18-5 the threshold is not shown safe on crowds
(0 of 3). Holm: 20 distinct contrasts, 9 dropped as identical to zero, 0 merged, 0 survive; R18-1b and R18-2 hold after
Holm (0 of 0 contrasts survive), the other verdicts do not hold. Results commit: cc253f8.

## 26. Paper 1 post-hoc time-scale sensitivity of the CDR (campaigns 12-18; not registered)

Post hoc, written after review r19, not registered. The registered CDR sums, per seed, the design's legitimate throughput over the
0.5 s bins of the attack window and divides by the reference cell's sum on the same seed. The capped CDR replaces each design bin by
`min(design bin, reference bin)` (same seed, same bin) before summing. The 0.5 s bins are first merged into bins of width w = 0.5, 1, 2
or 4 s aligned to the window start (w equal to the window length gives the registered CDR); window, reference cell, seeds and the `W_s^0.02` rule are those of
each campaign's registered analysis. It needs no simulator run: it reads the committed time series
`results/p1/lab7_round{12..18}_*_timeseries.csv` (about 260 MB) and imports `tools/p1_round{12..18}_analysis.py` for the cells, references,
windows and winning-set definitions (campaign 12: the rows of `table_r12_attr.tex` and `table_r12_loaded.tex`; campaign 13: the 15
scenario sets of `p1_round13_rules.txt`; `W_s^0.02` post hoc for both).

```bash
python tools/p1_posthoc_capped.py --selfcheck   # validation only: uncapped means from the time series vs results/p1/p1_round{12..18}_cells.csv
                                                # (tolerance 1e-4; observed max 5.0e-9 over 1,556 cells); exit status 1 on a mismatch
python tools/p1_posthoc_capped.py               # results/p1/p1_posthoc_capped.txt and papers/paper1/supplement/tables/tableS_capped_sets.tex and tableS_capped_example.tex
python tools/p1_posthoc_capped.py --claims      # results/p1/p1_posthoc_capped_claims.txt and
                                                # papers/paper1/supplement/tables/tableS_capped_{claims,contrasts,catchup,example}.tex
cd papers/paper1/supplement && latexmk -pdf supplement.tex   # Section "Post-Hoc: Time-Scale Sensitivity of the CDR" (sec:s-capped)
```

Each run takes under a minute on the host and needs `scipy`. Outputs are deterministic; the runs print the validation per campaign first.
`p1_posthoc_capped.txt` holds the definition, the validation, the summary counts (sets, best-design changes, winning-set changes, by
campaign and by TCP+UDP versus all-UDP users), one example of late delivery (`r14t_vdist_fsany`), then for each w a block with the summary, the list of changed sets, the paired contrasts of
campaigns 14 to 18 and the per-set and per-cell values with the catch-up share, outage share and maximum cumulative shortfall. `p1_posthoc_capped_claims.txt` holds the headline claims of the paper evaluated on both
metrics (registered and w = 0.5, 1, 2, 4 s), each with its criterion and per-set lines. Results (generated 2026-12-07): 143 sets; at w = 0.5 s
the best design changes in 40, the member set in 72, either in 79 (at w = 4 s: 18, 34, 42); of 22 claim rows, 21 hold on the registered CDR and
11, 12, 14 and 16 hold at w = 0.5, 1, 2 and 4 s.

## 27. Paper 1 campaign 19 (seeds 2601-2630)

Plan: `docs/plans/2026-12-07-p1-round19.md`, committed in 740d49b before any run, with the runner `tools/run_p1_round19.sh`,
the dispatcher `tools/run_p1_round19_queue.sh` and the analysis `tools/p1_round19_analysis.py`. 56 cells, 1,680 runs, all
exit 0. Two groups: `l` (28 cells: install latency at 100, 500 and 1,000 hosts, 30 s attack, `--actDelay` 0/5/10) and `n`
(28 cells: crowds of 160 and 240 new users at 1 Mb/s, no attacker). No change to `labs/lab7_closed_loop_ids.cc`: the binary is
the one gated for campaign 16 (`results/p1/verify_lab7_round16.log`, 31 of 31); every cell uses existing flags. Flag checks
before the campaign used seed 9001 (`results/p1/calib_r19/`).

From scratch, the queue runs groups l and n, each in six 5-seed blocks (`SEED_BASE` 2600, 2605, ..., 2625; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round19_b<k>`), 8 jobs at a time:

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round19_queue.sh > results/p1/lab7_round19_queue.log 2>&1 &"
```

One unsplit group can also be run alone (prefix `results/p1/lab7_round19_l`); `DRYRUN=1` lists the labels without running:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
GROUP=l bash tools/run_p1_round19.sh > results/p1/lab7_round19_l.log 2>&1
DRYRUN=1 GROUP=l bash tools/run_p1_round19.sh
```

Results are seed-deterministic, so run order and splitting do not matter. Integrity check: 1,680 summary rows, 56 cells x 30
seeds, no duplicate (scenario, seed) pair, and each runner log ends with `DONE`.

Analysis and tables (host). The analysis runs once, after all 1,680 runs:

```bash
python tools/p1_round19_analysis.py                       # globs results/p1/lab7_round19_*_summary.csv; writes
                                                          # results/p1/lab7_round19_attackwindow.csv, p1_round19_cells.csv,
                                                          # p1_round19_holm.txt, p1_round19_rules.txt
python tools/p1_round19_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round19_tables.py                         # papers/paper1/supplement/tables/tableS_r19_{latency,crowds}.tex
```

Reproduction from the committed attack-window file (no time series needed):

```bash
python tools/p1_round19_analysis.py --prefix <empty dir>/none --aw-csv results/p1/lab7_round19_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduced `p1_round19_holm.txt` byte for byte, and `p1_round19_cells.csv` and `p1_round19_rules.txt` in every
column and line except the mean number of user packets dropped by the mitigation (`legit_drops_mean`, `legit drops`), which the
attack-window file does not carry. Verdicts (`results/p1/p1_round19_rules.txt`): R19-1 the length rule in front of FQ-host is
not shown robust to 10 s of install latency at 100 to 1,000 hosts (0 of 3 floods non-inferior: +0.040, +0.156, +0.185); R19-2
(a) the calibrated threshold and (b) the always-on 82 pps limit are safe on a crowd of new users at the usual rate (4 of 4
crowds each; every contrast is exactly 0 on all 30 seeds). Holm: 3 distinct contrasts, 8 dropped as identical to zero, 0
merged, 0 survive; R19-2a and R19-2b hold after Holm (0 of 0 contrasts survive), R19-1 does not hold. Results commit: 252ba1c.


## 28. Paper 1 campaign 20 (seeds 2701-2730)

Plan: `docs/plans/2026-12-08-p1-round20.md`, committed in 2f1c157 before any run, with the runner `tools/run_p1_round20.sh`,
the dispatcher `tools/run_p1_round20_queue.sh` and the analysis `tools/p1_round20_analysis.py`. 78 cells, 2,340 runs, all
exit 0. Three groups: `r` (38 cells: length rule; u and v x dist, oog40, split15 x none, fqhost, fsany, fsanyfq, pablip,
thrppsc, plus the references ubase and vbase), `a` (24 cells: u and v x distz, n100 x none, fqhost, fsanyfq, pablip, thrppsc,
ppsaclc) and `l` (16 cells: install latency, u x split15, oog40, b100 at 30 s x none, fqhost, fsanyfq, fsanyfq_d10,
fsany_d10, plus the reference ubase_L30). Label form `r20<g>_<pop><scen>[_L30]_<design>[_dN]`. Totals: twelve staggered
campaigns (9 to 20), 2,465 cells, 73,950 runs.

Topology. Campaign 20 changes `labs/lab7_closed_loop_ids.cc` (commit 35a1215): optional `--accessRouters=K` (default 0 = the
existing dumbbell), `--accessRate`, `--accessDelays`. Every cell runs `--accessRouters=4 --accessRate=100Mbps
--accessDelays=2,10,25,50` (four access routers, one-way 2/10/25/50 ms links at 100 Mb/s, hosts attached round-robin, FIFO of
100,000 packets on the access devices). Gate log `results/p1/verify_lab7_round20.log`: with K=0 the output is byte-identical
to the old harness on five cells; with K=4 traffic crosses all four access routers with 0 access-layer drops.

From scratch, the queue runs groups r, a and l, each in six 5-seed blocks (`SEED_BASE` 2700, 2705, ..., 2725; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round20_b<k>`), 8 jobs at a time (18 jobs):

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round20_queue.sh > results/p1/lab7_round20_queue.log 2>&1 &"
```

One unsplit group can also be run alone (prefix `results/p1/lab7_round20_<g>`); `DRYRUN=1` lists the labels without running:

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
GROUP=l bash tools/run_p1_round20.sh > results/p1/lab7_round20_l.log 2>&1
DRYRUN=1 GROUP=l bash tools/run_p1_round20.sh
```

Results are seed-deterministic, so run order and splitting do not matter. Integrity check: 2,340 summary rows, 78 cells x 30
seeds, no duplicate (scenario, seed) pair, and each runner log ends with `DONE`.

Analysis and tables (host). The analysis runs once, after all 2,340 runs:

```bash
python tools/p1_round20_analysis.py                       # globs results/p1/lab7_round20_*_summary.csv; writes
                                                          # results/p1/lab7_round20_attackwindow.csv, p1_round20_cells.csv,
                                                          # p1_round20_holm.txt, p1_round20_rules.txt
python tools/p1_round20_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round20_tables.py                         # papers/paper1/supplement/tables/tableS_r20_{sets,latency}.tex
                                                          # (W_s^0.02 membership is parsed from p1_round20_analysis_stdout.txt)
```

Reproduction from the committed attack-window file (no time series needed):

```bash
python tools/p1_round20_analysis.py --prefix <empty dir>/none --aw-csv results/p1/lab7_round20_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduced `p1_round20_cells.csv`, `p1_round20_holm.txt` and `p1_round20_rules.txt` byte for byte.
Verdicts (`results/p1/p1_round20_rules.txt`): R20-1 holds, 6 of 6 sets (FS-any+FQ-host is the best design in every group-R
set); R20-2 holds, 5 of 6 (FS-any misses only v split15: +0.0159 [+0.0110, +0.0209]); R20-3 holds, 4 of 4 (Two-level-pps-82
is identical to PPS-82 on every seed in all four group-A sets); R20-4a holds (fsanyfq_d10 - fsanyfq: +0.0016 on split15,
+0.0063 on oog40) and R20-4b holds (+0.0437 on b100, upper bound +0.0469). Holm: 9 distinct contrasts, 4 dropped as
identical to zero (R20-3), 0 merged, 8 of 9 survive (the one that does not is R20-2 on v split15, p = 0.0514); all rules
hold after Holm (R20-2 with the registered slack of 1). Reported only: Two-level - FQ-host on distz, -0.0482 (u) and +0.0224
(v); fsany_d10 - fsanyfq, +0.175 to +0.178. Results commit: 0a5c374.

## 29. Paper 1 campaign 21 (seeds 2801-2830)

Plan: `docs/plans/2026-12-08-p1-round21.md`, committed in cbe0f57 before any run, with the runner `tools/run_p1_round21.sh`,
the dispatcher `tools/run_p1_round21_queue.sh` and the analysis `tools/p1_round21_analysis.py` (commit 279de8d). 96 cells,
2,880 runs, all exit 0 (the queue log records each job's own exit code from this campaign on; in the queue logs of campaigns
17 to 20 the "exit" field is that of `date`, and success there rests on complete rows and no `FAILED` line in the runner
logs). Three groups: `r` (48 cells: u and v x dist, oog40, split15 x none, fqhost, fsany, fsanyfq, fsany_P, fsanyfq_P,
fsany_Q, fsanyfq_Q), `a` (36 cells: u and v x distz, n100 x none, fqhost, ppsaclc, fsanyfq, thrppsc, fsanyfq_P, thrppsc_P,
fsanyfq_Q, thrppsc_Q) and `b` (12 cells: ubase and vbase x none, fsany, fsany_P, fsany_Q, fsanyfq_Q, thrppsc_Q; the
`none` cells are the references of every group). Label form `r21<g>_<pop><scen>_<design>[_P|_Q]`. Totals: thirteen
staggered campaigns (9 to 21), 2,561 cells, 76,830 runs.

Views. Campaign 21 changes `labs/lab7_closed_loop_ids.cc` and `labs/ids/mitigation-actuator.{h,cc}` (commit 6b78396):
optional `--ingressViews=0|1` (default 0), `--viewThreshold=<pps>` (default `--threshold`) and `--viewLog=0|1`. Every cell
runs campaign 20's topology (`--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50`); `_P` adds
`--ingressViews=1` (four views, each with the 3,000 pps trigger), `_Q` adds `--ingressViews=1 --viewThreshold=750`. View k
holds the hosts of access router k (host i of each class -> i mod 4; other sources -> view 0); each view has its own
detector, trigger, streak, hold, FlowSpec rule and per-source limit; enforcement stays at the bottleneck queue. Gate log
`results/p1/verify_lab7_round21.log` (22 identical, 0 differing): views off byte-identical to the old harness, one view
identical to no views, four views identical for none and fqhost; the policy unit test `TestFlowspecPerView` passes.

From scratch, the queue runs groups r, a and b, each in six 5-seed blocks (`SEED_BASE` 2800, 2805, ..., 2825; `SEEDS=5`;
`PREFIX_BASE=results/p1/lab7_round21_b<k>`), 8 jobs at a time (18 jobs):

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && nohup bash tools/run_p1_round21_queue.sh > results/p1/lab7_round21_queue.log 2>&1 &"
```

`DRYRUN=1 GROUP=<g> bash tools/run_p1_round21.sh` lists the labels without running. Integrity check: 2,880 summary rows,
96 cells x 30 seeds, no duplicate (scenario, seed) pair, no `FAILED` line, every queue job `exit 0`.

Analysis and table (host). The analysis runs once, after all 2,880 runs:

```bash
python tools/p1_round21_analysis.py                       # globs results/p1/lab7_round21_*_summary.csv; writes
                                                          # results/p1/lab7_round21_attackwindow.csv, p1_round21_cells.csv,
                                                          # p1_round21_holm.txt, p1_round21_rules.txt (stdout ->
                                                          # p1_round21_analysis_stdout.txt)
python tools/p1_round21_analysis.py --selfcheck           # compares the analysis labels with the runner's
python tools/p1_round21_tables.py                         # papers/paper1/supplement/tables/tableS_r21_sets.tex
```

Reproduction from the committed attack-window file:

```bash
python tools/p1_round21_analysis.py --aw-csv results/p1/lab7_round21_attackwindow.csv --out-dir <dir>
```

The `--aw-csv` run reproduced `p1_round21_cells.csv`, `p1_round21_holm.txt` and `p1_round21_rules.txt` byte for byte
(`results/p1/r21_awcheck/`). Verdicts (`results/p1/p1_round21_rules.txt`): R21-1 holds, 6 of 6 (FS-any+FQ-host at 750 pps is
the best design of W_Q in every group-R set); R21-2 holds, 6 of 6 (fsany_Q - fsany -0.0022 to +0.0057, upper bounds at most
+0.0120); R21-3 holds, both parts (fsany_P equals none and fsanyfq_P equals fqhost on every seed; fsany_P - fsany +0.349 to
+0.792); R21-4 fails (thrppsc_P in W_P in 2 of 4 sets: +0.0421 on v distz and +0.0246 on v n100; thrppsc_Q in W_Q in 4 of
4); R21-5 holds, 6 of 6 (the length rule at 750 pps fired on the v users alone in 18 of 30 runs, CDR +0.0030 [+0.0004,
+0.0057]; never on u). Holm: 18 distinct contrasts, 12 dropped as identical to zero, 1 merged, 16 of 18 survive (the two
that do not are the failed R21-4 contrasts). Results commit: 0909d6a.

## 30. Paper 1 campaign 22 (seeds 2901-2930)

Plan: `docs/plans/2026-12-08-p1-round22.md`, committed in 0ca597b before any run with the seed-9001 calibration
(`scratch/r22_calib/calib.sh`, `calib2.sh`, `analyze.py`, `analyze2.py`, `analysis.txt`, `analysis2.txt`); runner
`tools/run_p1_round22.sh` and dispatcher `tools/run_p1_round22_queue.sh` (bab28b6); analysis `tools/p1_round22_analysis.py`
(2522f31; fake-data generator `scratch/r22_fake/make_fake.py`). The plan's Section 6 (closed-form model predictions, from
`tools/p1_boundary_model.py` and `scratch/r22_calib/calib3.sh` / `out3/`) was added in 2895004 and corrected in 2d54ef7 while
the runs proceeded, before the analysis. 214 cells, 6,420 runs, 24 queue jobs, each exit 0. Four groups: `t` (102 cells,
sampled telemetry, dumbbell, attack 10-40 s, sim 62 s, window (10, 40]), `f` (38, FlowSpec rate action, dumbbell), `w` (40,
users and attackers 4:3:2:1 over four access routers) and `c` (34, attackers 7:1:1:1, users even); the `<pop>base_none` cell
of each group is the reference of that group. Label form `r22<g>_<pop><scen>_<design>`. Totals: fourteen staggered
campaigns (9 to 22), 2,775 cells, 83,250 runs.

Harness (commit 3a7806b; gate `results/p1/verify_lab7_round22.log`, 28 identical, defaults byte-identical; unit test
`TestFlowspecRateLimit`): `--telemetrySample=N` (detector sees each packet with probability 1/N, RNG stream 7200, counts it
N times; `0` exits 1), `--flowspecAction=discard|rate` with `--flowspecRate=<rate>` (token bucket, depth max(R x 0.1 s,
1500 B), full at rule activation, one per view), `--accessWeights` / `--attackAccessWeights` (smooth weighted round-robin;
equal weights reproduce i mod K; printed as `[access] hosts per access router: ...`) and `--viewThresholds=t0,..,t3`.
Design suffixes: `_n1`, `_n100`, `_n1000` (`--telemetrySample`), `_n1000w5` (plus `--idsWindow=5`); `rl` =
`--flowspecAction=rate --flowspecRate=2.5Mbps`; `_S` one detector, `_P` `--ingressViews=1`, `_Q` plus
`--viewThreshold=750`, `_H` plus `--viewThresholds=1200,900,600,300`.

From scratch (groups t, f, w, c, each in six 5-seed blocks, `SEED_BASE` 2900, ..., 2925; 8 jobs at a time):

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && bash tools/run_p1_round22_queue.sh > results/p1/lab7_round22_queue.log 2>&1"
```

Analysis, tables and model (host); the analysis ran once, after all 6,420 runs:

```bash
python tools/p1_round22_analysis.py > results/p1/p1_round22_analysis_stdout.txt
python tools/p1_round22_analysis.py --selfcheck
python tools/p1_round22_tables.py        # supplement/tables/tableS_r22_t.tex, tableS_r22_fwc.tex
python tools/p1_boundary_model.py        # Supplementary Section sec:s-model
python tools/p1_round22_analysis.py --prefix scratch/r22_fake/nomatch \
    --aw-csv results/p1/lab7_round22_attackwindow.csv --out-dir <dir>
```

With `--aw-csv`, pass a `--prefix` that matches no file, or the raw summaries are globbed as well. The `--aw-csv` run
reproduced rules, Holm, cells and standard output byte for byte (`results/p1/r22_awcheck/`). Verdicts
(`results/p1/p1_round22_rules.txt`): all seven hold. R22-1 6/6 (fsanyfq_n100 best in each T R set); R22-2a vbase
fsany_n1000 +0.1455 [+0.1309, +0.1602], R22-2b ubase +0.0031 [+0.0016, +0.0045]; R22-3 thrppsc_n100 - ppsaclc +0.0458,
+0.0504, +0.2373, +0.2376; R22-4a fsanyfqrl - fsanyfq -0.0043, -0.0044, -0.0042, -0.0017; R22-4b fsanyrl - fsany +0.0002,
+0.0004; R22-5a W vbase fsany_Q +0.1847 [+0.1621, +0.2074], R22-5b fsany_H +0.0031 [+0.0010, +0.0053]; R22-6 4/4
(fsanyfq_H best); R22-7a fsany_P - fsany_S +0.6316, +0.3629, +0.3830, +0.2236; R22-7b 4/4 (fsanyfq_P best). Holm: 18
distinct contrasts, none dropped, 18 survive. In the analysis stdout the line "fsanyfq_n1000w5 CDR (vs none)" prints the
contrast against None, not the CDR (the per-cell lines give the CDR). Results commit: 0516d32.


## 31. Paper 1 campaign 23 (seeds 3001-3030)

Plan: `docs/plans/2026-12-08-p1-round23.md` with the harness flag `--flowspecScope=view|global` (commit 4c6353b, before
any run; identity check: `r22c_vdist_fsany_P` seed 2901 with `view` reproduces the campaign-22 summary row in every
column, smoke files in `scratch/r23_smoke/`); runner `tools/run_p1_round23.sh` and dispatcher
`tools/run_p1_round23_queue.sh` (f3e8b87); analysis `tools/p1_round23_analysis.py` (d8d288d; fake-data generator
`scratch/r23_fake/make_fake.py`). 134 cells, 4,020 runs, 18 queue jobs, each exit 0. Groups `w` (56 cells, 4:3:2:1),
`c` (38, attackers 7:1:1:1) and `s` (40, dumbbell sampling sweep, attack 10-40 s, sim 62 s). Label form
`r23<g>_<pop><scen>_<design>`. New design suffixes: `g` = `--flowspecScope=global` (every active view rule installed at
all four access routers; rate action keeps one bucket per rule and router), `rl` = rate action, `_nN` for
N in 1, 10, 30, 100, 300, 1000, 3000. Totals: fifteen staggered campaigns (9 to 23), 2,909 cells, 87,270 runs.

```bash
docker exec -d ns3_container bash -c "cd /workspace/ns-3-allinone/ns-3-dev && bash tools/run_p1_round23_queue.sh > results/p1/lab7_round23_queue.log 2>&1"
python tools/p1_round23_analysis.py --selfcheck
python tools/p1_round23_analysis.py > results/p1/p1_round23_analysis_stdout.txt
python tools/p1_round23_tables.py        # supplement/tables/tableS_r23.tex
python tools/p1_round23_analysis.py --prefix scratch/r23_fake/nomatch     --aw-csv results/p1/lab7_round23_attackwindow.csv --out-dir <dir>
```

The analysis ran once, after all runs (results commit 4e7d314): R23-1, 3, 4, 7, 8 hold; R23-2 fails (it holds in 1 of 4 sets); R23-5 and
R23-6 fail on part (a); Holm 17 of 22 (2 contrasts identical to zero dropped). The `--aw-csv` rerun is byte-identical
(`results/p1/r23_awcheck/`).

Post hoc (decides nothing): `python tools/p1_round23_posthoc.py > results/p1/p1_round23_posthoc.txt` gives the split15 first-mitigation
times, runs never mitigating and late-window attack throughput (Section VI-H, Supplementary sec:s-r23) and the users'
attack-window delay under the rate action.

## 32. Paper 1 campaign 24 (seeds 3031-3060)

Rule hold-down under 7:1:1:1 split detection (answers review r27, C S1). Plan `docs/plans/2026-12-09-p1-round24.md`;
38 cells, 1,140 runs; no harness change (`--flowspecHold=5` on campaign 23's group C designs).

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
bash tools/run_p1_round24_queue.sh > results/p1/lab7_round24_queue.log 2>&1   # 6 jobs, GROUP=h, 5-seed blocks
# host, repository root
python tools/p1_round24_analysis.py > results/p1/p1_round24_analysis_stdout.txt
```

Outputs `results/p1/p1_round24_rules.txt` (verdicts, Holm, reported items and the post-hoc first-mitigation diagnostic),
`p1_round24_cells.csv`, `lab7_round24_attackwindow.csv`. Verdicts: R24-1 fails (+0.177, +0.089), R24-2 to R24-5 hold;
Holm 4 of 6. Totals: sixteen staggered campaigns (9 to 24), 2,947 cells, 88,410 runs.

## 33. Paper 1 campaign 25 (seeds 3061-3090)

Central detection with export delay against per-router rules (answers review r28, C S2). Plan
`docs/plans/2026-12-09-p1-round25.md`; 26 cells, 780 runs; no harness change (`--actDelay=1,2` on one detector,
per-router triggers with `--flowspecScope=global --flowspecHold=5`, attackers 7:1:1:1).

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
bash tools/run_p1_round25_queue.sh > results/p1/lab7_round25_queue.log 2>&1   # 6 jobs, GROUP=e, 5-seed blocks
# host, repository root
python tools/p1_round25_analysis.py > results/p1/p1_round25_analysis_stdout.txt
```

Outputs `results/p1/p1_round25_rules.txt`, `p1_round25_cells.csv`, `lab7_round25_attackwindow.csv`. Verdicts: R25-1 fails
(1/2; -0.086 u, -0.021 v n.s.), R25-2 fails (0/2), R25-3 holds; Holm 3 of 6. Totals: seventeen staggered campaigns
(9 to 25), 2,973 cells, 89,190 runs.

## 34. Paper 1 campaign 26 (seeds 3091-3120)

Equal decision delay on both paths (answers review r29). Plan `docs/plans/2026-12-09-p1-round26.md`; 18 cells,
540 runs; no harness change (`--actDelay=1,2` on one detector and on per-router triggers with network-wide rules and
`--flowspecHold=5`, attackers 7:1:1:1).

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev
bash tools/run_p1_round26_queue.sh > results/p1/lab7_round26_queue.log 2>&1   # 6 jobs, GROUP=q, 5-seed blocks
# host, repository root
python tools/p1_round26_analysis.py > results/p1/p1_round26_analysis_stdout.txt
```

Outputs `results/p1/p1_round26_rules.txt`, `p1_round26_cells.csv`, `lab7_round26_attackwindow.csv`. Verdicts: R26-1,
R26-2, R26-3 hold; Holm 6 of 6. Totals: eighteen staggered campaigns (9 to 26), 2,991 cells, 89,730 runs.

## 35. Paper 1 campaign 27 (seeds 3121-3150)

Delay only on the network-wide copies of per-router rules (answers review r30). Plan
`docs/plans/2026-12-09-p1-round27.md`; 34 cells, 1,020 runs. Harness flag `--remoteDelay=N` (commit d56bf3d; needs
`--flowspecScope=global`): each view's rule acts at its own ingress at once and at the other ingresses N decisions later.
Identity: `--remoteDelay=100` equals `--flowspecScope=view` on every summary column (seed 3091;
`bash tools/p1_round27_identity_test.sh` in the container writes `results/p1/p1_round27_identity_summary.csv`).

```bash
# inside ns3_container, /workspace/ns-3-allinone/ns-3-dev (rebuild first: ./ns3 build lab7_closed_loop_ids)
bash tools/run_p1_round27_queue.sh > results/p1/lab7_round27_queue.log 2>&1   # 6 jobs, GROUP=k, 5-seed blocks
# host, repository root
python tools/p1_round27_analysis.py > results/p1/p1_round27_analysis_stdout.txt
```

Verdicts: R27-1 fails (1/2), R27-2 fails (0/2), R27-3 holds; Holm 2 of 6. Totals: nineteen staggered campaigns
(9 to 27), 3,025 cells, 90,750 runs.

## 36. Post-hoc bootstrap check of campaigns 25-27

`python tools/p1_bootstrap_check_r25_27.py > results/p1/p1_bootstrap_check_r25_27.txt` (host, repository root; reads the
committed campaign 25-27 files). BCa seed bootstrap (10,000 resamples, fixed RNG seed) against the registered t
intervals of the 18 registered contrasts: verdicts agree on 15; R25-1 v, R27-1 v and R27-2 u are t failures the
bootstrap would pass. Registered verdicts are unchanged.

## 37. Evidence files committed after the r35 numeric audit

Files behind numbers in the paper that were previously untracked:

- `results/p1/calib_r18/` — per-window feature rows of the seed-9001 calibration runs. The maximum non-attack per-source
  rate is 74 pps (background node 10.4.1.1); the 80 users (10.2.x) peak at 59 pps in both populations. The 82 pps limit is
  74 x 1.1, i.e. 10% above the non-attack peak.
- `scratch/r22_calib/out/` — campaign-22 trigger calibration runs (per-view user peaks, same 74/59 pps split).
- `scratch/r12_partial/`, `scratch/r12_partial2/` — the 155-run and 10,070-run partial campaign-12 results the analysis
  script was run on before the full campaign (paper VII).
- `results/p1/lab7_round17_b*_c_timeseries.csv` — campaign-17 time series behind the results figure, panel (a).
- `results/p1/ids_model_adv_golden.csv` and `results/p1/ids_model_adv_roundtrip.log` — the adversarial-model golden file
  regenerated by the step-3 retrain (the retrained model is byte-identical to `results/p1/ids_model_adv.txt`, md5
  3fccde19e440430957fcf474208e31d0) and the step-4 round-trip gate passing 22,059/22,059 rows within 1e-6.
