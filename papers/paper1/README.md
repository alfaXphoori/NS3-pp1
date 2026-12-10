# Building this manuscript

## Build the PDF

From this directory (`papers/paper1/`):

```
latexmk -pdf main.tex
```

If `latexmk` is not available, the manual four-pass fallback:

```
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

`IEEEtran.cls` must be available in your TeX distribution (it ships with
TeX Live and MiKTeX; if it does not resolve, install the `ieeetran` package
for your distribution). No other non-standard class or package is required
beyond what `main.tex` loads (`booktabs`, `amsmath`/`amssymb`, `algorithmic`,
`url`, `xcolor`, `siunitx`).

## Directory layout

| Path | Contents |
| :--- | :--- |
| `main.tex` | Document skeleton: title, abstract, `\section` commands and `\input` of each section file, bibliography. Do not move a `\section` out of this file. |
| `sections/` | One `.tex` fragment per section (`00_abstract.tex` ... `08_conclusion.tex`), each starting at `\subsection` level with no `\section` of its own. |
| `figs/` | PDF figures. **Generated copies** — see below. |
| `tables/` | `.tex` table fragments (`\input` from the results section). **Generated copies** — see below. |
| `refs.bib` | The only citation keys usable in the manuscript. |
| `NOTATION.md` | The shared drafting contract: symbols, method names, metric definitions, run accounting, and the citation keys that exist. Read it before editing any section. |

## `figs/` and `tables/` are generated — never hand-edit them

Every file in `figs/` and `tables/` is a copy of an artifact produced from
the CSVs in `results/` by a script in `tools/`. If a figure or table looks
wrong, fix the generating script or the upstream data, regenerate, and copy
the output here — do not edit the PDF or `.tex` fragment directly, or the
next regeneration will silently overwrite the fix.

## Regenerating figures and tables

Run from the repository root (inside the ns-3 container, or with a Python 3
environment that has the CSVs under `results/` available):

```
python3 tools/plot_fig1.py   # -> results/p1/fig1_legit_timeseries.pdf
python3 tools/plot_fig2.py   # -> results/p1/fig2_esr_vs_rate.pdf
python3 tools/plot_fig3.py   # -> results/p1/fig3_dr_vs_fpr.pdf
python3 tools/plot_fig4.py   # -> results/p1/fig4_cdr_vs_lambda.pdf
python3 tools/plot_fig5.py   # -> results/p1/fig5_evasion_ablation.pdf
python3 tools/plot_fig6.py   # -> results/p1/fig6_esr_vs_collateral.pdf
python3 tools/make_tables.py # -> results/p1/table1_summary.tex, results/p1/table2_feature_usage.tex
```

Then copy the outputs into `papers/paper1/figs/` and `papers/paper1/tables/` respectively.

## Re-running the campaigns

All commands below run inside the ns-3 container (`docker compose exec ns3
bash`) from the ns-3 working directory, after building the lab7 target:

```
cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4
bash tools/verify_lab7.sh                       # invariant gate; must pass before trusting any run
```

| Script | Seeds | Produces |
| :--- | :--- | :--- |
| `tools/collect_lab7_training.sh` | 101-130 | `results/p1/lab7_train_features.csv` (training features; not committed) |
| `tools/collect_lab7_adv_training.sh` | 201-215 | `results/p1/lab7_train_features_adv.csv` (base rows + low-rate attacks; not committed) |
| `tools/train_ids_model.py` | (trains on the above) | `results/p1/ids_model.txt`, `results/p1/ids_model_adv.txt` |
| `tools/run_lab7_sweep.sh` | 1-30 | `results/p1/lab7_summary.csv`, `results/p1/lab7_timeseries.csv` (Stage B, 2,550 runs) |
| `tools/run_lab7_evasion.sh` | 1-30 | `results/p1/lab7_evasion_summary.csv` (Stage C+D, cumulative 3,240 runs) |
| `tools/run_rq5_confirm.sh` | 301-330 | `results/p1/lab7_rq5confirm_summary.csv` (840 runs) |

All four campaign scripts support `SEEDS=`, `PREFIX=`, and `RESUME=1` (the
default) to resume an interrupted run without duplicating completed
`(scenario, seed)` pairs. See each script's header comment for the exact
model-training and seed-contamination ordering constraints before rerunning
from scratch.

## Finding unfinished work

```
grep -rn 'TODO' sections/
```

No `\TODO{...}` markers remain in `sections/` or `main.tex`; the grep above is the check
(it should print nothing; use `grep -n 'TODO' main.tex` for `main.tex`, where only the macro definition matches). A `\TODO{...}` renders in
red in the compiled PDF.

## State of the draft

The manuscript cites 73 references, each checked against Crossref or
OpenAlex; `refs.bib` holds 78 entries. `NOTATION.md` section 3 lists the
keys. The main-paper numbers come from round 7 (seeds 1401-1430); round 8
(seeds 1501-1530) is described in `../../REPRODUCING.md` section 15. To regenerate every
number from scratch and check it against the paper, follow
`../../REPRODUCING.md`.
