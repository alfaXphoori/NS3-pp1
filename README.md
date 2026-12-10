# Closed-Loop Evaluation of DDoS Mitigation Designs (Paper 1 Artifact)

Artifact repository for *"A Closed-Loop Evaluation of DDoS Mitigation Designs: Length Rules, Host-Fair Queueing and Per-Source Attribution"* (submitted to IEEE TNSM) by Phoori Chantima (Department of Computer Engineering, Kalasin University, Thailand). The paper compares 22 mitigations in closed-loop ns-3 over nineteen pre-registered campaigns (9 to 27; 3,025 cells, 90,750 runs). Every cell, contrast and verdict is reproduced by committed scripts from committed per-run files; see [`REPRODUCING.md`](REPRODUCING.md) (sections 16 onward cover campaigns 9 to 27, section 36 the post-hoc bootstrap check, section 37 the evidence files behind audited numbers). Pre-registrations are under `docs/plans/` (`*-p1-round*.md`), committed before each campaign's runs.

Earlier versions of this repository (Round 7, seeds 1401-1430) remain in the history.

## Repository Layout

- [`labs/`](labs/) — ns-3 simulation scenarios (`lab7_closed_loop_ids.cc` and teaching Labs 1–6) and core C++ IDS modules under `labs/ids/` (`flow-feature-extractor`, `ids-detector`, `mitigation-actuator`, `host-fair-filter`, `reactive-attacker`), plus `ids_score_tool.cc`.
- [`tools/`](tools/) — Model training (`train_ids_model.py`), campaign runners (`run_p1_round7.sh`, `run_p1_round6.sh`, `run_p1_round3.sh`–`round5.sh`, `run_p1_revision.sh`, `run_lab7_*.sh`, `run_rq5_confirm.sh`), verification gates (`verify_lab7.sh`, `test_model_roundtrip.py`), statistical analyses (`p1_round7_*.py`, `stats_tests.py`), table/figure generators (`make_round7_tables.py`, `plot_fig*.py`), and BCCC-2024 feature/scoring tools (`pcap_features.py`, `bccc_label.py`, `bccc_score.py`).
- [`results/p1/`](results/p1/) — Committed summary CSVs and attack-window metrics (including `lab7_round7*`, `lab7_round7w*`, `lab7_round7x*`, and `lab7_round7y*`), exported Random Forest models (`ids_model.txt`, `ids_model_adv.txt`, `ids_model_adv_noshare.txt`, and replicates under `replicates/`), statistical/rule outputs, generated LaTeX tables (`table_r7_*.tex`, `tableS_r7_*.tex`, `tableS_r7{6,7}.tex`), and `similarity_manifest.json`.
- [`papers/paper1/`](papers/paper1/) — IEEE TNSM LaTeX manuscript (`main.tex`, `sections/`, `figs/`, `tables/`, `refs.bib`), supplementary material (`supplement/supplement.tex`), `NOTATION.md`, and build instructions ([`papers/paper1/README.md`](papers/paper1/README.md)).
- [`docs/`](docs/) — Experiment plans, Stage B specifications, and Round-7 dated plans/addenda (`2026-10-22-p1-round7.md` through `2026-10-26-p1-round7-addendum-r7-7.md`).
- [`Dockerfile`](Dockerfile) & [`docker-compose.yml`](docker-compose.yml) — Pinned ns-3 build environment (`ns-3-dev` `a16f7438`, `ns-3-allinone` `a5438371`).

## Quickstart & Reproducibility

See [`REPRODUCING.md`](REPRODUCING.md) for step-by-step instructions to:
1. Build the pinned ns-3 environment and run the automated invariant gates (`bash tools/verify_lab7.sh`).
2. Regenerate all statistical outputs, tables, and figures from the committed CSVs and models.
3. Rerun individual seed checks or full simulation campaigns and rebuild the manuscript PDFs (`papers/paper1/README.md`).

> **Note on external data:** The real-trace transfer evaluation (`tools/bccc_score.py`) uses `BCCC-cPacket-Cloud-DDoS-2024` (Behaviour-Centric Cybersecurity Center, York University), which is obtained separately from the dataset publisher and is not redistributed in this repository. Similarly, copyrighted publisher texts checked via `results/p1/similarity_manifest.json` are excluded.
