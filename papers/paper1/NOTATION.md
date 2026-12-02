# Shared drafting contract — READ FIRST, FOLLOW EXACTLY

Every section of this manuscript is drafted by a different writer. This file is the
contract that keeps them consistent. **Do not invent anything that contradicts it,
and do not change this file.**

**Paper title:** "Where Per-Source Attribution Pays: A Closed-Loop Evaluation of DDoS
Mitigation Designs".
(Round 4 title, superseded: "Where Per-Source Attribution Pays: A Closed-Loop Evaluation
of Detection Granularity, Actuators and Collateral Damage in DDoS Mitigation".)
(Round 3 title, superseded: "Separating Trigger from Attribution in Closed-Loop DDoS
Mitigation: A Two-Level Per-Source Detector Against an Evasion-Aware Attacker".)

## Round 7 (supersedes the round-4 and round-6 blocks where they conflict)

Plan: `docs/plans/2026-10-22-p1-round7.md` (cells, metrics, decision rules R7-1..R7-5) and
`docs/plans/2026-10-23-p1-round7-framing.md`. Canonical names: `tools/figstyle.py`
(`DESIGN_LABEL`, `DEFENSE_LABEL`); every table and figure takes names from there.

- **Seed block 1401-1430**, n = 30 per cell, disjoint from every earlier block. Every number in the main
  paper's round-7 results comes from this block.
- **Rule "source-IP key default":** all forest designs decide per source IP (`--decisionKey=srcip`) in every
  main table; the (IP, port) key is kept only for Two-level (lambda = 1) for continuity (`pablport`).
- **Label prefixes:** `r7_` (UDP scenario cells), `r7v_` (victim-capacity cells, `--serverRate=10Mbps`),
  `r7t_` (TCP legitimate transport), `r7p_` (profiling cells, `--profile=1`). Label form `r7_<scen>_<design id>`.
- **Run accounting:** round 7, 276 cells, 8,280 runs (1401-1430), `results/p1/lab7_round7_<group>_summary.csv`.
- **Supplement:** cells in `supplement/tables/tableS_r7_full.tex`, `tableS_r7_profile.tex` (Section S`sec:s-r7`).
  Tables moved from the main paper to the supplement keep their labels: `tab:h2h` (round 3, superseded by the
  round-7 matrix), `tab:tcp`, `tab:forests`; the main paper cites them as `S-tab:h2h`, `S-tab:tcp`,
  `S-tab:forests`. Also cited: `S-sec:s-ood`, `S-sec:s-bccc`, `S-tab:s-traincomp`.

Design names (id = design id in `tools/run_p1_round7.sh` and `DESIGN_LABEL`):

| id | Name | flags |
| :--- | :--- | :--- |
| none | None | `--defense=none --threshold=1000` |
| fifo10k | None (10240p) | `--defense=none --threshold=1000 --queueMaxSize=10240p` |
| fq | FQ-CoDel | `--defense=fq` |
| fqhost | FQ-host | `--defense=fq_host` |
| fqnoaqm | FQ (no AQM) | `--defense=fq_noaqm` |
| codel | CoDel | `--defense=codel` |
| agg05 | Flag-all | `--defense=aggregate --threshold=3000 --lambda=0.5` |
| agg1 | Blackhole | `--defense=aggregate --threshold=3000 --lambda=1.0` |
| aggrl | Policer | `--defense=aggregate_rl --threshold=3000` |
| aggsig | Policer-sig | `--defense=aggregate_sig --threshold=3000` |
| hl1 / hl4 | Hashlimit-1M / Hashlimit-4M | `--defense=hashlimit --hlRate=1Mbps` / `4Mbps` |
| hl1t | Hashlimit-1M (trig.) | `--defense=hashlimit --hlRate=1Mbps --hlTriggered=1 --threshold=3000` |
| b2ip | Forest | `--defense=ml --threshold=1000 --lambda=1.0 --decisionKey=srcip` (adversarially retrained forest) |
| pablip | Two-level | `--defense=twolevel --threshold=3000 --lambda=1.0 --decisionKey=srcip` |
| pablport | Two-level (IP,port) | as pablip without `--decisionKey=srcip` |
| pip | Two-level+loop | `--defense=twolevel_cl --threshold=3000 --decisionKey=srcip` |
| pablipns | Two-level (no share) | pablip with `ids_model_adv_noshare.txt` |
| pablip_rs2 / pablip_rs10 | Two-level (rs2) / (rs10) | pablip with replicate forests `random_state` 2 / 10 |
| pablip1k | Two-level @1000 | pablip with `--threshold=1000` |
| thrbytes | Two-level-bytes | `--defense=twolevel_thr --level2Feature=byte_rate --bpsLevel2=876054 --bpsLevel2Low=451168` |
| fqb2ip / fqpablip / fqpip | FQ+Forest / FQ+Two-level / FQ+Two-level+loop | design above plus `--innerQdisc=fqcodel` |

Old code to new name (use the new name everywhere in prose, captions and tables; the old codes survive
only in the `--defense=` flags and CSV suffixes of section 4):

| old | new |
| :--- | :--- |
| B0 | None |
| B1 | Per-source pps |
| B1-agg | Flag-all |
| B1-agg (lambda = 1) | Blackhole |
| B1-agg-RL | Policer |
| B2 | Forest |
| B2 (adv) / retrained | Forest (retrained) |
| B3-cl | Forest+loop |
| P-abl | Two-level |
| P | Two-level+loop |
| B1-2L | Two-level-pps |
| FQ | FQ-CoDel |

The suffix "(no share)" is kept. Sections 1-2 and 4-9 below still use the old codes; read them through this table.

## Round 6 corrections (supersede the round-4 block where they conflict)

- C3 is now: `share_of_total` causes the UDP crowd collateral in all 11 forests trained with it
  (10,107-15,304 legitimate drops per run inside a crowd on seeds 1301-1330) and in none of the 11 trained
  without it; it does NOT explain the split+mimicry gain, which ranges 4.45-16.31 Mbps across forests with
  or without the feature (Table `tab:forests`, `tools/p1_round6_analysis.py`). Never write that the feature
  "carries" the split+mimicry gain.
- Rule 1: frozen test 2/5 (FQ alone 1/5, B1-agg-RL alone 4/5); with paired per-seed CDR 3/5, 2/5, 5/5
  (`tools/p1_rule1_paired.py`). The evaluation framing is the authors' choice, not the rule's verdict.
- "Pre-registered" is not used: the rules were fixed before round 3 but not deposited externally, and the
  script was committed with the round-3 results. Rounds 4-5 are exploratory; round 6 (seeds 1301-1330)
  confirms them.
- Training data contain flash crowds of 10 and 20 UDP users (19,277 of 35,389 base rows); they contain no TCP
  users and no attack inside a crowd. Never write that the model "never saw the 20-user load".
- Abstract limit (TNSM): 75-200 words.
- Prefixes: `r6_`/`r6t_`/`r6sz_` (round-6 confirmation, primary forests), `r6r{k}_` (replicate forest
  random_state k). Replicate models: `results/p1/replicates/`.
- Run accounting: round 5, 240 runs (1201-1230); round 6, 1,680 + 3,000 runs (1301-1330).

## Round 4 supersedes §1, §2 and §7 below

The paper is a **controlled closed-loop evaluation** organised by factor: actuator,
detection granularity, decision key, mitigation strength (fixed lambda 0.5 / 1.0,
adaptive loop) and legitimate transport (UDP / TCP). User-facing outcomes are
primary, delivered attack traffic secondary, ESR / recall tertiary. P is one of ten
evaluated designs, not "the proposed method". Contributions:

- **C1.** Closed-loop harness and protocol: n = 30 per cell, disjoint seed blocks,
  paired (common-random-number) contrasts, four pre-registered rules reported
  verbatim, including rule 1's comparator flaw.
- **C2.** Granularity map: FQ best user QoS when no flow overloads its share but
  barely slows the attack; aggregate actuators drop legitimate packets on a crowd
  with no attacker (52,610 flag-all, 18,291 token bucket; flag-all at lambda = 1:
  105,267); per-source forest at lambda = 1 suffices where not evaded; the
  aggregate-triggered second level helps only where the per-source model is evaded
  (split+mimicry under either key) and costs legitimate drops inside a crowd.
- **C3.** `share_of_total` causes both: retrained without it, crowd drops vanish
  (11,566 -> 0, 8,822 -> 0) and so does the split+mimicry 15x4 gain (ESR 1.00).
  TCP crowd collateral persists without it (1,319), i.e. distribution shift.
- **C4.** Evaluation artefacts: (IP, port) key manufactured an evasion channel;
  run averages dilute by up to 38/8 = 4.75x; lambda = 0.5 baselines understate fixed
  mitigation; ESR hides a detected-but-delivered attack; a crowd-alone score margin
  fails with an attack inside the crowd.

Rule 1 sensitivity (same frozen code, comparator fixed instead of "better of"):
against FQ alone 1 of 5 pass (split15); against B1-agg-RL alone 4 of 5 (all but
dist). As registered: 2 of 5. The paper adopts the evaluation framing and says so.

Round-4 names: **(no share)** = forest retrained without `share_of_total`
(`results/p1/ids_model_adv_noshare.txt`, tau_low 0.0398; scenario prefixes `r4ns_`,
TCP `r4nst_`); **size spoofing** = split+mimicry with `--evadeSize=1` (`r4sz_`);
fixed-lambda / key fill cells `r4f_`. Round-5 prefixes: `r5_`, TCP `r5t_` (8 reviewer-requested cells: IP-key no-share split15, TCP B2 $\lambda=1$, split30 baselines). Main-paper floats: `tab:features_def`,
`tab:threat`, `tab:designs`, `tab:h2h`, `tab:ablations`, `tab:tcp` (TCP table, now in
the main paper), `fig:esr_rate`, `fig:map` (`figs/fig7_granularity_map.pdf`,
`tools/plot_fig7.py`). `tab:summary` and `fig:tradeoff` moved to the supplement.
Tables print byte-weighted attack-window delay and the mean +- CI of the
seed-matched per-seed CDR. In-text paired statistics: `tools/p1_prose_numbers_r4.py`
-> `results/p1/p1_prose_numbers_r4.txt`.

---

## 0. Absolute rules

1. **Every number you write must be copied from a file in this repository.** The
   permitted sources are listed per-section in your task. If a number you want is
   not in one of those files, write `\TODO{...}` instead of guessing. A fabricated
   number is the single worst defect this draft can contain.
2. **Never invent a citation.** The only citation keys that exist are in
   `papers/paper1/refs.bib`. Section 3 of this file lists the relevant ones. If a claim
   needs a reference that is not there, write `\TODO{cite: <what is needed>}`.
3. **English only** in `.tex` files. The source documents are in Thai; translate,
   do not transliterate.
4. **Write only the files you own.** Do not touch `main.tex`, `NOTATION.md`, or
   any section file you were not assigned.
5. No `\section{...}` command in the section files — `main.tex` issues those.
   Start your file at `\subsection{...}` level unless your task says otherwise.
6. Do not claim a result is "significant" unless the corresponding row of a
   `results/p1/lab7_stats_*.csv` file gives `p_value` and `cohens_d`. Quote both.

---

## 1. The paper in one paragraph (every section must be consistent with this)

An ML intrusion detection system that decides **per source** is precise but can be
evaded for free by splitting the attack across more hosts; an IDS that decides on the
**aggregate** cannot be evaded but cannot attribute, so it punishes a flash crowd that
contains no attacker at all. This is a dilemma of *detection granularity*, not of model
quality. The proposed method (**P**) escapes it by splitting the two jobs: the aggregate
signal is used only as a **trigger** that lowers the per-source score threshold, while
every drop decision still comes from the per-source model. A feedback loop then adapts
the mitigation aggressiveness. Everything is measured in a closed-loop ns-3 simulation
in which detection, mitigation and an adaptive adversary all run inside the simulation.

## 2. Contributions — use this list verbatim (intro and abstract must agree)

- **C1.** A closed-loop ns-3 evaluation testbed in which the detector, the mitigation
  actuator and an adaptive adversary all run inside the simulation, so that collateral
  damage to legitimate users is *measured* rather than assumed. All results use n = 30
  seeds per cell with 95% confidence intervals and Welch's t-test with Cohen's d.
- **C2.** Evidence that a per-source ML detector degrades into a *volume* detector:
  three of nine features are never used in a single split of any trained model
  (Table II), and the attack is therefore evaded **at no cost** simply by splitting it
  across more hosts — evasion success rate jumps 0.00 to 1.00 at the 5 to 4 Mbps
  per-source step while the attack power delivered to the victim is unchanged
  (4.22 to 4.16 Mbps) and the victim is hurt *more* (undefended delay 79.5 to
  94.9 ms from the 6-host to the 30-host rung).
- **C3.** Evidence that the aggregate detector is the mirror image: unevadable, but
  with no attribution. On a flash crowd containing no attacker it raises 37 alerts at
  precision 0.000 and drops 58,394 legitimate packets (Stage B, default 1000 pps
  threshold; at 3000 pps the same crowd loses 52,188 packets to 32.3 alerts, so never
  pair 37 with 52,188).
- **C4 (round 3).** An evaluation of the trigger/attribution split: the only defense
  that substantially cuts attack traffic when splitting is combined with mimicry, under
  either decision key (attack window 10.4 vs 16.0 Mbps for B1-agg-RL and FQ, no legitimate
  drops, seeds 1201-1230). The forest is needed (B1-2L fails); the (IP, port) key produced
  the earlier ESR 0.97 channel; fixed lambda = 1.0 beats the feedback loop. Do not use the
  old C4 wording (closes the surviving channel; 2.430 vs 3.262 Mbps) as a contribution.
- **C5.** A confirmatory re-run of the post-hoc research question on a disjoint seed
  block (seeds 301-330, 840 runs) that neither the model nor the finding had seen,
  plus an ablation (`twolevel` vs `twolevel_cl`) that separates the contribution of
  the detector from that of the feedback loop.

## 3. Citation keys that exist (papers/paper1/refs.bib) — no others may be used

Every entry in `refs.bib` has been checked against Crossref (DOI) or OpenAlex.
The keys below are the ones cited in the manuscript (the 40 original keys plus the 8 related-work keys added 2026-10-16). `refs.bib` also holds
two verified but uncited entries, `mothukuri2021federated` and
`chen2025veritas`. What each cited key is used for:

| topic | keys |
| :--- | :--- |
| ML-IDS surveys, datasets, representative detectors | `buczak2016survey`, `ferrag2022deepids`, `bhuyan2014anomaly`, `sharafaldin2018cicids`, `mirsky2018kitsune`, `doriguzzi2020lucid` |
| critiques of ML-IDS evaluation | `sommer2010outside`, `arp2023lessons`, `engelen2021cicids`, `apruzzese2023sok` |
| DDoS defense with enforcement; measuring damage to legitimate users | `mirkovic2004taxonomy`, `zargar2013survey`, `mirkovic2002dward`, `mahajan2002aggregates`, `giotis2014openflow`, `yan2016sdnddos`, `zhang2020poseidon`, `mirkovic2006measuring` |
| ML inside the simulation loop | `gawlowicz2020ns3gym`, `yin2021ns3ai`, `wilhelmi2021simulators`, `riley2010ns3` |
| adversarial evasion | `corona2013adversarial`, `biggio2018wild`, `rosenberg2021adversarial`, `han2021evaluating`, `sharon2022tantra`, `apruzzese2022modeling`, `apruzzese2023real` |
| flash crowd vs. attack; aggregate detection | `jung2002flash`, `yu2012discriminating`, `lakhina2005mining`, `mahajan2002aggregates`, `behal2017flash` |
| learned closed-loop mitigation | `simpson2020perhost`, `malialis2015multiagent` |
| load-adaptive per-packet scoring; in-network detect-and-mitigate | `kim2004packetscore`, `kim2006packetscore`, `alcoz2022acc`, `ilha2021euclid`, `liu2021jaqen` |
| self-similar traffic (Pareto on/off) | `leland1994selfsimilar`, `paxson1995wide`, `willinger1997selfsimilarity` |
| fair queueing, AQM baseline; problem-space evasion constraints | `hoeilandjorgensen2018fqcodel`, `stoica1998csfq`, `pierazzi2020problemspace` |
| model and tooling | `breiman2001random`, `pedregosa2011sklearn` |
| simulation credibility, reproducibility | `pawlikowski2002credibility`, `kurkowski2005manet`, `bajpai2019dagstuhl` |

Related-work keys added 2026-10-16 (each verified against Crossref by DOI unless noted;
claims about them are limited to what the abstract or title supports):

| key | verification |
| :--- | :--- |
| `simpson2020perhost` | Crossref DOI 10.1109/tnsm.2019.2960202 (IEEE TNSM 17(1), 2020) |
| `malialis2015multiagent` | Crossref DOI 10.1016/j.engappai.2015.01.013 (Eng. Appl. AI 41, 2015); abstract unavailable, claim is title-level only |
| `kim2004packetscore` | Crossref DOI 10.1109/infcom.2004.1354679 (IEEE INFOCOM 2004) |
| `kim2006packetscore` | Crossref DOI 10.1109/tdsc.2006.25 (IEEE TDSC 3(2), 2006) |
| `alcoz2022acc` | Crossref DOI 10.1145/3544216.3544263 (ACM SIGCOMM 2022); OpenAlex W4290991406 |
| `ilha2021euclid` | Crossref DOI 10.1109/tnsm.2020.3048265 (IEEE TNSM 18(3), 2021) |
| `liu2021jaqen` | no DOI; USENIX Security 21 publisher page https://www.usenix.org/conference/usenixsecurity21/presentation/liu-zaoxing (not found in Crossref/OpenAlex) |
| `behal2017flash` | Crossref DOI 10.1016/j.comnet.2017.02.015 (Computer Networks 116, 2017); abstract unavailable, claim is title-level only |
| `hoeilandjorgensen2018fqcodel` | Crossref DOI 10.17487/rfc8290 (RFC 8290, RFC Editor, Jan 2018); https://www.rfc-editor.org/rfc/rfc8290 |
| `pierazzi2020problemspace` | Crossref DOI 10.1109/sp40000.2020.00073 (IEEE S&P 2020, pp. 1332-1349) |
| `stoica1998csfq` | Crossref DOI 10.1145/285243.285273 (ACM SIGCOMM CCR 28(4), 1998, pp. 118-130; SIGCOMM '98) |

Related-work keys added 2026-10-22 for round 7 (each verified against Crossref by DOI):

| key | verification |
| :--- | :--- |
| `dietzel2018stellar` | Crossref DOI 10.1145/3281411.3281413 (ACM CoNEXT 2018) |
| `zhang2004hhh` | Crossref DOI 10.1145/1028788.1028802 (ACM IMC 2004) |
| `mirkovic2006benchmarks` | Crossref DOI 10.1109/milcom.2006.302006 (MILCOM 2006) |
| `studer2009coremelt` | Crossref DOI 10.1007/978-3-642-04444-1_3 (ESORICS 2009) |
| `kang2016spiffy` | Crossref DOI 10.14722/ndss.2016.23147 (NDSS 2016) |
| `lee2013codef` | Crossref DOI 10.1145/2535372.2535398 (ACM CoNEXT 2013) |
| `xu2022xatu` | Crossref DOI 10.1145/3555050.3569121 (ACM CoNEXT 2022) |
| `fu2021whisper` | Crossref DOI 10.1145/3460120.3484585 (ACM CCS 2021) |

Five entries previously listed here (`bhuiyan2022mlids`, `nguyen2024fedids`,
`alshammari2023ddos`, `sacco2023deep`, `wang2025darwin`) matched no publication
in Crossref or OpenAlex and were removed on 2026-10-05. The 34 remaining
unverified, off-topic entries (5G/O-RAN, Wi-Fi, satellite, IoT, LTE) were
removed on 2026-10-07.

A claim about what a cited paper does must be supported by that paper's abstract
or text, not by its title. A new reference is added only after its DOI resolves
on Crossref; if a claim needs support that is not yet here, write
`\TODO{cite: <specific kind of work needed>}`. Do not invent bib entries.

## 4. Method names — one name per concept, everywhere

| Paper name | `--defense=` flag | scenario suffix in CSVs | what it is |
| :--- | :--- | :--- | :--- |
| **B0** | `none` | `_none` | no defense (queue disc still installed, lambda = 0) |
| **B1** | `threshold` | `_threshold` | per-source packet-rate threshold |
| **B1-agg** | `aggregate` | `_aggregate` | router-wide aggregate packet-rate threshold |
| **B2** | `ml` | `_ml`, `_mladv` | per-source ML detector, fixed lambda |
| **B3-cl** | `closedloop` | `_closedloop`, `_cladv` | per-source ML detector + feedback loop (closed-loop single-level baseline, formerly named B3-cl; evadable) |
| **P-abl** | `twolevel` | `_twolevel` | two-level detector + **fixed** lambda (ablation) |
| **P** | `twolevel_cl` | `_twolevel_cl`, `_twolevelcl` | **the proposed method**: two-level detector + feedback loop |
| **B1-agg-RL** | `aggregate_rl` | `_aggrl` | triggered token-bucket limiter: 18 Mbps rate (`--rlRate`), 15,000 B burst (`--rlBurst`), trigger 3000 pps; no per-source decision |
| **FQ** | `fq` | `_fq` | `FqCoDelQueueDisc` on the bottleneck, no detector |
| **B1-2L** | `twolevel_thr` | `_twolevelthr` | non-ML two-level: per-source `pkt_rate` threshold 1000 pps (`--ppsLevel2`) lowered to 515 pps (`--ppsLevel2Low`) while the trigger fires; 515 = max benign training `pkt_rate` 467 + 10%; trigger 3000 pps; with feedback loop |
| **P (IP key)** | `twolevel_cl --decisionKey=srcip` | `_ip` | P, B2 or B3-cl deciding per source IP only (rule 2 below) |
| **P @1000** | `twolevel_cl --threshold=1000` | `_t1000` | P with the aggregate trigger at 1000 pps (B1-agg-RL at 1000 pps: `_aggrl_t1000`) |
| **P-abl** (lambda = 1) | `twolevel --lambda=1.0` | `_twolevel_l1` | P-abl with fixed lambda = 1.0 (also `_mladv_l1` for B2, `_aggregate_l1` for B1-agg) |

Round-3 cell suffixes: `_tauNNN` (tau_low override), `_scores` (per-row score dump),
`_t1000`, `_ip`, `_l1`. Scenario prefixes: `r3_` (round 3), `r3t_` (TCP, supplement S1),
`r3c10_` (10 clients, supplement S4).

The `adv` suffix (`mladv`, `cladv`) means the model was **adversarially retrained**.
B1 of Stage A and B1 of Stage B are *not* the same detector — Stage A counted
router-wide pps, Stage B decides per source. That is exactly why B1-agg exists as a
separate condition, and the distinction must be stated wherever B1 first appears.

## 5. Symbols — use these, define each at first use

| Symbol | Meaning | Value |
| :--- | :--- | :--- |
| $W$ | IDS decision window | 1 s |
| $S$ | sub-windows per window (burstiness) | 10 (100 ms each) |
| $\mathbf{x} \in \mathbb{R}^9$ | per-key feature vector | see Table in Sec. III |
| $f(\mathbf{x}) \in [0,1]$ | per-source detector score (random forest, 50 trees) | — |
| $\tau$ | normal per-source decision threshold | 0.5 |
| $\tau_{\text{low}}$ | lowered threshold used while the aggregate trigger is firing | 0.04 |
| $\Theta$ | aggregate packet-rate trigger threshold | swept: 500-6000 pps |
| $\lambda \in [0,1]$ | mitigation aggressiveness (drop probability for flagged sources) | swept: 0, 0.25, 0.5, 0.75, 1.0 |
| $\Delta\lambda$ | feedback step | 0.25 |
| $K$ | consecutive quiet windows before lambda is released | 3 |
| $\lambda_{\max}$ | upper bound | 1.0 |

Decision key: **(source IP, destination port)** per window, observed at the router.
Not the 5-tuple — a source that randomises its source port would otherwise explode
the state table, and real routers enforce policy at source-IP granularity.

## 6. Metrics — these definitions, these names

| Metric | Definition |
| :--- | :--- |
| **ESR** (evasion success rate) | fraction of runs in which an attacker that is present raises **zero** alerts |
| **CDR** (collateral damage ratio) | legitimate throughput lost relative to the no-defense baseline |
| **DR** / **FPR** | detection rate / false-positive rate at the key-per-window level |
| precision / recall | over key-per-window decisions, from `tp/fp/tn/fn` columns |
| `legit_drops_by_mitigation` | legitimate packets dropped **by the defense itself** — the honest measure of collateral damage, and the y-axis of Fig. 6 |
| detection-to-mitigation latency | `first_mitigate_time` - `first_detect_time` |

## 7. Float labels — fixed. Reference them, do not rename them.

| Label | Content | File |
| :--- | :--- | :--- |
| `fig:timeseries` | Fig. 1 legitimate throughput and delay vs time, all defenses, ddos6 | `figs/fig1_legit_timeseries.pdf` |
| `fig:esr_rate` | Fig. 2 ESR vs per-source attack rate (the splitting staircase) | `figs/fig2_esr_vs_rate.pdf` |
| `fig:roc` | Fig. 3 DR vs FPR, and legitimate packets dropped vs FPR | `figs/fig3_dr_vs_fpr.pdf` |
| `fig:lambda` | Fig. 4 CDR vs lambda, and who actually drops anything | `figs/fig4_cdr_vs_lambda.pdf` |
| `fig:ablation` | Fig. 5 evasion-flag ablation (size / port / shape) | `figs/fig5_evasion_ablation.pdf` |
| `fig:tradeoff` | Fig. 6 ESR vs legitimate packets dropped — the money figure | `figs/fig6_esr_vs_collateral.pdf` |
| `tab:summary` | Table I confirmatory-block summary (seeds 301-330) | `tables/table1_summary.tex` |
| `tab:features` | Table II feature usage in the trained models | `tables/table2_feature_usage.tex` |
| `tab:h2h` | Table V head-to-head against B1-agg-RL, FQ and B1-2L (round 3) | `tables/table5_head_to_head.tex` |
| `tab:ablations` | Table VI ablations: IP key, fixed lambda, trigger 1000 (round 3) | `tables/table6_ablations.tex` |
| `tab:threat` | threat-model table in Section III | in `sections/03_system_model.tex` |

Section labels: `sec:intro`, `sec:related`, `sec:model`, `sec:method`, `sec:setup`,
`sec:results`, `sec:discussion`, `sec:conclusion`. Added in the revisions:
`sec:model-threat`, `sec:rev-baselines` (Table `tab:h2h`), `sec:rev-ablations`
(Table `tab:ablations`), `sec:rev-scores`, `sec:rev-sens`, `sec:rev-trigger`,
`sec:rev-attacks`. Supplement tables S1 (TCP users) and S2 (clean 10 clients) live in
`supplement/supplement.tex` (`supplement/tables/tableS1_tcp.tex`, `tableS2_clean10.tex`).

Each figure's own plotting script carries a Thai docstring at the top of
`tools/plot_figN.py` explaining exactly what it shows — read it before writing a caption.

## 8. Run accounting — get this right, it is easy to get wrong

| Campaign | Runs | Seeds | File |
| :--- | ---: | :--- | :--- |
| Stage B main campaign | 2,550 | 1-30 | `results/p1/lab7_summary.csv` |
| Stage C + D (one campaign, cumulative) | 3,240 | 1-30 | `results/p1/lab7_evasion_summary.csv` |
| RQ5 confirmation | 840 | 301-330 | `results/p1/lab7_rq5confirm_summary.csv` |
| Revision campaign (round 2) | 2,640 | 1101-1130 | `results/p1/lab7_revision_*_summary.csv` |
| Round 3 (146 cells x 30 seeds) | 4,380 | 1201-1230 | `results/p1/lab7_round3_<group>_summary.csv` (groups refs, agg, key, lam, thr, trig1000, tcp, clean10, tau, scores, pulse, queue) |
| Round 6 (56 + 100 cells x 30 seeds) | 4,680 | 1301-1330 | `results/p1/lab7_round6_{confirm1,confirm2,reps_k2..k11}_summary.csv` |
| Round 4 (52 cells x 30 seeds) | 1,560 | 1201-1230 | `results/p1/lab7_round4_{noshare,size,fill}_summary.csv` |
| Round 5 (8 cells x 30 seeds) | 240 | 1201-1230 | `results/p1/lab7_round5_cells_summary.csv` |
| Model training | — | 101-130 | not committed; regenerate with `tools/collect_lab7_training.sh` |
| Adversarial retraining | — | 201-215 | as above |

**Stage C and Stage D wrote to the same file.** 3,240 is a cumulative total that
already contains Stage C's 2,250. Never add 2,250 + 3,240. The campaign total is
3,240. Seed blocks are disjoint by construction so that the model never sees a run it
is scored on.

## 9. Things that must be stated honestly (reviewers will find them otherwise)

1. **P drops 7.6 legitimate packets on the discovery block's flash crowd**, and 0.0 on
   the confirmatory block. Never write "zero". The correct phrasing: this false
   positive is seed-dependent and rare — 1 occurrence in 60 seeds across both blocks.
2. **RQ5 was formulated after seeing Stage B/C data.** It was confirmed on a disjoint
   seed block precisely because reporting it on the discovery data would be HARKing.
   Say so in the text; it is a strength, not something to hide.
3. **On the confirmatory flash crowd, P flags nothing** — its legitimate throughput
   and delay are bit-for-bit identical to B0 (18.284 Mbps, 221.928 ms). The
   aggregate trigger *does* fire there; P flags nothing because no legitimate key
   scores above tau_low. Never write that the trigger "never fires". It preserves 5.57 Mbps of legitimate throughput that B1-agg
   destroys, but it leaves the congestion delay untouched (221.9 ms vs B1-agg's 24.6 ms).
   P refuses to mislabel congestion as attack; it does not solve congestion. Say both halves.
4. **The cost of the second level when nobody is evading is rare, not zero**
   (corrected 2026-10-06; see Section 7, "What the Second Level Costs When There
   Is Nothing to Evade"). In Stage B the two-level and single-level detectors are
   bit-for-bit identical *by construction*: the Stage B model has no
   `threshold_low`, so the trigger cannot lower anything. That is why the P curve
   in Fig. 1 lies on top of B3-cl, and the caption must say it is by construction,
   not evidence. With the adversarial model (tau_low = 0.04), the two-level
   detector matches the single-level one on all 30 seeds of the non-evasive
   attack cells and of the confirmatory flash crowd, and on 29 of 30 seeds of the
   discovery flash crowd. On the 30th, P-abl dropped 451 legitimate packets and P
   dropped 229. Never write "not by a single bit" or "zero cost".
5. **The queue's `MaxSize` is in packets, not bytes** (1000p, the ns-3 default), so
   packet size affects delay directly. Spoofing packet size cut delay from 82.5 to 30.0 ms
   while still being caught 100% of the time — this must be stated, or it reads as the
   attack weakening itself.
6. **Adversarial retraining only closes the tactic that is in the training set:**
   splitting is closed completely (ESR 0.00), port+shape mimicry is not (ESR still 0.97).
7. **Distribution shift:** training data was collected with `--defense=none` so that
   features were not perturbed by mitigation, but at deployment mitigation is active.
8. **The feedback loop amplifies a detector that fires; it cannot replace one.** Where
   evasion succeeds (the port-and-shape cell, ESR 0.97), B3-cl is identical to B2 on the
   29 of 30 seeds in which the detector never fires, because a detector that never
   fires never drives lambda up. Not "exactly" on all 30: on the one seed with an
   alert, the loop acts.

9. **Round-3 pre-registered decision rules** (fixed before the runs; outcome from
   `results/p1/lab7_round3_decision.txt`, summarised):
   - Rule 1 (P vs the better of B1-agg-RL and FQ on attack-window attack throughput):
     2 of 5 scenarios pass (split15, finevade) -> framing A, the minimum.
   - Rule 2 (per-IP decision key): B2 per-IP ESR evade = 0.00 (srcport key 0.93),
     split15 = 0.17 (srcport 1.00) -> retire "closes the surviving channel" = True;
     split15 method claim allowed = False.
   - Rule 3 (fixed lambda = 1.0, P-abl vs P): P-abl at lambda = 1.0 is within margin
     or better on every metric -> the loop is NOT a performance contribution = True.
   - Rule 4 (non-ML two-level B1-2L vs P): B1-2L is not TOST-equivalent to P in any
     scenario and has ESR 1.00 on four of five (P: 0.00) -> forest is NOT a
     contribution = False, i.e. the forest is a contribution.
10. **Overclaims that are now forbidden:**
    - Do not claim the port+shape channel closure as a result. Closing it was an
      artefact of the (IP, destination port) decision key; with an IP key B2 alone
      has ESR 0.00 on it (rule 2). The earlier C4 wording "closes the surviving
      evasion channel" must not be used as a method claim.
    - Do not present the feedback loop as a performance contribution (rule 3):
      fixed lambda = 1.0 is as good or better.
    - Do not claim zero collateral on TCP flash crowds (supplement S1).
    - Wherever P is compared with FQ, report FQ's better legitimate protection.

## 10. LaTeX conventions

- `\TODO{...}` is defined in `main.tex` and renders in red. Use it freely; it is the
  approved way to mark a gap.
- Cross-reference with `\cref` is **not** available — use `Fig.~\ref{fig:x}`,
  `Table~\ref{tab:x}`, `Section~\ref{sec:x}`.
- Units: `Mbps`, `ms`, `pps`, `packets`. Non-breaking space before units: `4.22~Mbps`.
- Numbers: quote means to 3 significant figures with the CI as reported in the CSV,
  e.g. `2.430 $\pm$ 0.183~Mbps`. Do not round away a digit that the source file has.
- Thai text must not appear in any `.tex` file.
