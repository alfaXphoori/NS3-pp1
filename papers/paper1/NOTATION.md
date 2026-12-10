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

## Round 27 (added after campaign 27; adds to the round-26 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-09-p1-round27.md`; analysis `tools/p1_round27_analysis.py`; outputs
`results/p1/p1_round27_rules.txt`, `p1_round27_cells.csv`.

- **Campaign 27, seeds 3121-3150**, n = 30, 34 cells, 1,020 runs (group `r27k`, attackers 7:1:1:1).
  Totals: nineteen staggered campaigns (9 to 27), 3,025 cells, 90,750 runs.
- **`fsany_Pgh5_rN`** = per-router triggers, network-wide rules, 5-window hold-down, `--remoteDelay=N`: own rule at once,
  copies at the other ingresses N windows late (the deployed delay model).

## Round 26 (added after campaign 26; adds to the round-25 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-09-p1-round26.md`; analysis `tools/p1_round26_analysis.py`; outputs
`results/p1/p1_round26_rules.txt`, `p1_round26_cells.csv`.

- **Campaign 26, seeds 3091-3120**, n = 30, 18 cells, 540 runs (group `r26q`, attackers 7:1:1:1).
  Totals: eighteen staggered campaigns (9 to 26), 2,991 cells, 89,730 runs.
- **`fsany_Pgh5_dN`** = per-router triggers, network-wide rules, 5-window hold-down, `--actDelay=N` (same delay as
  `fsany_S_dN`).

## Round 25 (added after campaign 25; adds to the round-24 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-09-p1-round25.md`; analysis `tools/p1_round25_analysis.py`; outputs
`results/p1/p1_round25_rules.txt`, `p1_round25_cells.csv`.

- **Campaign 25, seeds 3061-3090**, n = 30, 26 cells, 780 runs (group `r25e`, attackers 7:1:1:1).
  Totals: seventeen staggered campaigns (9 to 25), 2,973 cells, 89,190 runs.
- **`_dN` suffix on `fsany_S`** = `--actDelay=N`: the single detector decides on the counts of N windows ago
  (export or distribution delay of N s); per-router designs in this campaign have no delay.

## Round 24 (added after campaign 24; adds to the round-23 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-09-p1-round24.md`; analysis `tools/p1_round24_analysis.py`; outputs
`results/p1/p1_round24_rules.txt`, `p1_round24_cells.csv`.

- **Campaign 24, seeds 3031-3060**, n = 30, 38 cells, 1,140 runs (group `r24h`, attackers 7:1:1:1).
  Totals: sixteen staggered campaigns (9 to 24), 2,947 cells, 88,410 runs.
- **`h5` suffix** = `--flowspecHold=5`: each view keeps its last rule for 5 windows after its trigger stops.
- **`lt0` test** = one-sided, H0 delta >= 0; holds if the 95% upper bound is below 0.

## Round 23 (added after campaign 23; adds to the round-22 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-08-p1-round23.md`; analysis `tools/p1_round23_analysis.py`; outputs
`results/p1/p1_round23_{rules,holm}.txt`, `p1_round23_cells.csv`; tables `tools/p1_round23_tables.py`.

- **Campaign 23, seeds 3001-3030**, n = 30, 134 cells, 4,020 runs (groups `r23w` 56, `r23c` 38, `r23s` 40).
  Totals: fifteen staggered campaigns (9 to 23), 2,909 cells, 87,270 runs.
- **Scope:** "own rule" = each access router applies only its view's rule (campaigns 21-22 and `view`); "network-wide" =
  `g` suffix, `--flowspecScope=global`. **Samples per window** = users' mean pkt/s at the detector / N (1 s window).
- **"Fired"** = runs of 30 in which the rule dropped at least one user packet (`legit_drops_by_mitigation > 0`).

## Round 22 (added after campaign 22; adds to the round-21 and earlier blocks, supersedes nothing)

Plan: `docs/plans/2026-12-08-p1-round22.md`; analysis `tools/p1_round22_analysis.py`; outputs
`results/p1/p1_round22_{rules,holm}.txt`, `p1_round22_cells.csv`, `p1_round22_analysis_stdout.txt`; tables
`tools/p1_round22_tables.py`; model `tools/p1_boundary_model.py`; queue `tools/run_p1_round22_queue.sh`.

- **Campaign 22, seeds 2901-2930**, n = 30, 214 cells, 6,420 runs (groups `r22t` 102, `r22f` 38, `r22w` 40, `r22c` 34).
  Totals: fourteen staggered campaigns (9 to 22), 2,775 cells, 83,250 runs.
- **Modes:** sampling `n1` unsampled, `n100` 1:100, `n1000` 1:1000, `n1000w5` 1:1000 with 5 s windows ("sampled
  telemetry" in the text = packet sampling, each sampled packet counted N times); `rl` = "rate action" (matches admitted
  at 2.5 Mb/s, 1.1 x the users' 2.24 Mb/s peak at 328 B); split modes S (one detector), P (views at 3,000), Q (views at
  750), H ("share-scaled", 1,200/900/600/300). Group W = "4:3:2:1" (users and attackers); group C = "70% of the attackers
  behind one router" (7:1:1:1, users even).
- **Where the tables live:** supplement `tab:s-r22-t`, `tab:s-r22-f`, `tab:s-r22-wc`, section `sec:s-r22`; model section
  `sec:s-model`; main text Sections `sec:res-r22` and `sec:disc-model`.
- **Verdict wording the paper must keep:** all seven rules hold, also after Holm. The model predicted five of them (R22-2,
  R22-3, R22-4, R22-5 with R22-5b flagged at risk, R22-7), made no prediction for R22-1 or R22-6, and underestimated how
  often sampled triggers fire on the users (28 of 30 all-UDP runs at 1:100). At 1:1000 with all-UDP users the stack's
  CDR is 0.012 to 0.067 and FQ-host beats it on 15x4 (reported, not registered).
- **Bibliography:** campaign 22 adds no reference.

## Round 21 (added after campaign 21; adds to the round-20, round-19, round-18, round-17, round-16, round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-08-p1-round21.md`; analysis `tools/p1_round21_analysis.py`; outputs
`results/p1/p1_round21_{rules,holm}.txt`, `p1_round21_cells.csv`, `p1_round21_analysis_stdout.txt`; table
`tools/p1_round21_tables.py`; queue `tools/run_p1_round21_queue.sh`.

- **Campaign 21, seeds 2801-2830**, n = 30, 96 cells, 2,880 runs (groups `r21r` 48, `r21a` 36, `r21b` 12). Label form
  `r21<g>_<pop><scen>_<design>[_P|_Q]`. Totals: thirteen staggered campaigns (9 to 21), 2,561 cells, 76,830 runs.
- **Modes:** S (no suffix) = one view, the edge router, trigger 3,000 pps (as campaign 20); P (`_P`) = `--ingressViews=1`,
  four views each with the 3,000 pps trigger; Q (`_Q`) = `--ingressViews=1 --viewThreshold=750`, four views at 750 pps.
  All on campaign 20's topology. "Split detection", "one detector per access router" and "views" in the text mean P or Q;
  W_S, W_P, W_Q are the winning sets taken over None-free designs of that mode (fqhost and ppsaclc belong to every mode).
- **Names:** group R = `u` / `v` x `dist`, `oog40`, `split15` (as campaign 20); group A = `distz`, `n100` (as campaign 20);
  group B = the users alone (`ubase`, `vbase`); references `r21b_ubase_none`, `r21b_vbase_none`.
- **Holm:** 18 distinct contrasts, 12 dropped as identical to zero, 1 merged, 16 of 18 survive (one-sided 0.025); the failed
  ones are the R21-4 contrasts at P on `vdistz` and `vn100`.
- **Where the table lives:** supplement `tab:s-r21-sets` (`supplement/tables/tableS_r21_sets.tex`), section `sec:s-r21`;
  main text Section `sec:res-topo2` ("Round Trips and Split Detection").
- **Verdict wording the paper must keep:** four of five rules hold. With each view's trigger at the router's 3,000 pps no view
  fires on dist, oog40 or split15 (predicted by the calibration seed): FS-any equals None on every seed and the stack equals
  FQ-host (R21-3). Scaled to 750 pps, FS-any+FQ-host is best in all 6 group-R sets (R21-1) and FS-any is non-inferior to the
  one-view rule (R21-2, upper bounds at most +0.012). R21-4 fails: the 82 pps limit at 3,000 pps is outside W_P on v distz
  (+0.042) and v n100 (+0.025); at 750 it is in W_Q in all four. R21-5 holds: on the users alone the scaled rule costs at
  most +0.003 (fired in 18 of 30 all-UDP runs, never with TCP+UDP users).
- **Bibliography:** campaign 21 adds no reference.

## Round 20 (added after campaign 20; adds to the round-19, round-18, round-17, round-16, round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-08-p1-round20.md`; analysis `tools/p1_round20_analysis.py`; outputs
`results/p1/p1_round20_{rules,holm}.txt`, `p1_round20_cells.csv`, `p1_round20_analysis_stdout.txt`; tables
`tools/p1_round20_tables.py`; queue `tools/run_p1_round20_queue.sh`.

- **Campaign 20, seeds 2701-2730**, n = 30, 78 cells, 2,340 runs (groups `r20r` 38, `r20a` 24, `r20l` 16). Label form
  `r20<g>_<pop><scen>[_L30]_<design>[_dN]`. Totals: twelve staggered campaigns (9 to 20), 2,465 cells, 73,950 runs.
- **Topology:** every cell runs `--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50` (new flags, harness
  commit 35a1215): four access routers, one-way 2/10/25/50 ms links at 100 Mb/s, hosts attached round-robin, FIFO of 100,000
  packets on the access devices; default `--accessRouters=0` is the old dumbbell, byte-identical (gate
  `results/p1/verify_lab7_round20.log`). "Multi-ingress topology" in the text means this configuration.
- **Names:** group R = length rule, populations `u` / `v` x floods `dist` (30 x 2 Mb/s, 1024 B, port 8080), `oog40` (40 x
  1.5 Mb/s, port+shape mimicry), `split15` (15 x 4 Mb/s, mimicry) as campaign 14, 8 s window, designs `none`, `fqhost`,
  `fsany`, `fsanyfq`, `pablip`, `thrppsc`, references `r20r_ubase_none`, `r20r_vbase_none`. Group A = copied size on the
  users' port: `distz` (30 hosts, 300 B, port 8080), `n100` (100 hosts, 300 B, 250 pps per host), designs `none`,
  `fqhost`, `fsanyfq`, `pablip`, `thrppsc`, `ppsaclc`; references shared with group R. Group L = install latency, `u` x
  `split15`, `oog40`, `b100` (100 x 0.6 Mb/s), 30 s attacks (`_L30`, window (10, 40] s), designs `none`, `fqhost`, `fsanyfq`,
  `fsanyfq_d10`, `fsany_d10` (`_d10` = `--actDelay=10`), reference `r20l_ubase_L30_none`.
- **Holm:** 9 distinct contrasts (six R20-2, two R20-4a, one R20-4b), 4 dropped as identical to zero (R20-3), 0 merged, 8 of 9
  survive (one-sided 0.025); the failed one is R20-2 on `vsplit15` (p = 0.0514). All rules hold after Holm (R20-2 with the
  registered slack of 1).
- **Where the tables live:** supplement `tab:s-r20-sets`, `tab:s-r20-latency` (`supplement/tables/tableS_r20_*.tex`), section
  `sec:s-r20`.
- **Verdict wording the paper must keep:** on the multi-ingress topology with RTTs of 2 to 50 ms one way, FS-any+FQ-host is the
  best design in all 6 group-R sets (R20-1, 6/6); FS-any alone is in W_s^0.02 in 5 of 6 (R20-2) and misses only v `split15`
  (+0.0159 [+0.0110, +0.0209]); Two-level-pps-82 is in W_s^0.02 in all 4 group-A sets and is identical to PPS-82 on every seed
  (R20-3, 4/4); the 10-window install-latency cost of the stack is +0.0016 (`split15`) and +0.0063 (`oog40`), non-inferior,
  and +0.0437 on `b100`, not non-inferior (upper bound +0.0469; campaign 19: +0.040) (R20-4); reported only: Two-level
  - FQ-host on `distz` is -0.0482 (u) and +0.0224 (v); FS-any with 10 windows - FS-any+FQ-host is +0.175 to +0.178.
- **Bibliography:** campaign 20 adds no reference.

## Round 19 (added after campaign 19; adds to the round-18, round-17, round-16, round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-07-p1-round19.md`; analysis `tools/p1_round19_analysis.py`; outputs
`results/p1/p1_round19_{rules,holm}.txt`, `p1_round19_cells.csv`; tables `tools/p1_round19_tables.py`; queue
`tools/run_p1_round19_queue.sh`.

- **Campaign 19, seeds 2601-2630**, n = 30, 56 cells, 1,680 runs (groups `r19l` 28, `r19n` 28). Label form
  `r19<g>_<pop><scen>[_L30]_<design>[_dN]`. Totals: eleven staggered campaigns (9 to 19), 2,387 cells, 71,610 runs.
- **Names:** group L = install latency at scale: population `u` (80 users at 1 Mb/s, TCP on 80/443 + UDP on 8080) under a
  port+shape mimicry flood of 1024 B packets, 60 Mb/s in total, 10-40 s (`_L30`, simulation 62 s), spread over `b100` =
  100 x 0.6 Mb/s, `b500` = 500 x 0.12 Mb/s, `b1000` = 1000 x 0.06 Mb/s; designs as campaign 14 (`fsany`, `fsanyfq`, with
  `_d5` / `_d10` = `--actDelay=5` / `10`, N IDS windows of 1 s) plus `fqhost`, `portaclfq` (Port ACL+FQ-host) and `none`;
  reference `r19l_ubase_L30_none` (no attacker). Group N = crowds of new users at the usual per-user rate: `n160u`, `n160v`,
  `n240u`, `n240v` = 160 or 240 users at 1 Mb/s (2 and 3 times the 80 users), `u` = TCP on 80/443 + UDP on 8080, `v` = all
  UDP, no attacker (`--numAttackers=0`), window (10, 18] s, CDR reference is the crowd's own `none` cell; designs `none`,
  `fqhost`, `thrppsc` (Two-level-pps-82), `ppsaclc` (PPS-82), `fsany`, `fsanyfq`, `pablip`.
- **Registered secondary (decides nothing):** the CDR with each bin capped at the reference bin, bins of 0.5 s and 2 s
  (`cdr05_mean`, `cdr2_mean` in `p1_round19_cells.csv`).
- **Holm:** 3 distinct contrasts (the R19-1 contrasts), 8 dropped as identical to zero (R19-2a and R19-2b), 0 merged, 0
  survive (one-sided 0.025); R19-2a and R19-2b hold after Holm (0 of 0 contrasts survive), R19-1 does not hold.
- **Where the tables live:** supplement `tab:s-r19-latency`, `tab:s-r19-crowds` (`supplement/tables/tableS_r19_*.tex`),
  section `sec:s-r19`.
- **Verdict wording the paper must keep:** the length rule in front of FQ-host is not shown robust to 10 s of install latency
  at 100 to 1,000 hosts (0 of 3 floods; +0.040, +0.156, +0.185); FQ-host alone at 500 and 1,000 hosts is worse than None, so
  the stack's latency robustness depends on FQ-host protecting the users until the rule arrives, which holds only while hosts
  are few; the calibrated threshold and the always-on 82 pps limit are safe on a crowd of new users at the usual rate (4 of 4
  crowds each), while FS-any and FS-any+FQ-host drop the all-UDP crowds (CDR 0.494 at 160 users, 0.249 at 240).
- **Bibliography:** campaign 19 adds no reference.

## Round 18 (added after campaign 18; adds to the round-17, round-16, round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-07-p1-round18.md`; analysis `tools/p1_round18_analysis.py`; outputs
`results/p1/p1_round18_{rules,holm}.txt`, `p1_round18_cells.csv`; tables `tools/p1_round18_tables.py`; queue
`tools/run_p1_round18_queue.sh`.

- **Campaign 18, seeds 2501-2530**, n = 30, 116 cells, 3,480 runs (groups `r18e` 72, `r18m` 32, `r18r` 12). Label form
  `r18<g>_<pop><scen>_<design>`. Main paper totals now: ten staggered campaigns (9 to 18), 2,331 cells, 69,930 runs.
- **Names:** Hashlimit-463k (`hlc`: per-source token-bucket policer, `--defense=hashlimit --hlRate=463kbps`, the users' peak
  byte rate 52,584 B/s x 1.1, always on); Two-level-pps-273 (`thrppsw`: `--ppsLevel2Low=273`, calibrated on mixed-size
  users: 248 pps x 1.1); populations `w` = 80 all-UDP users with one packet size each drawn from 200-1400 B
  (`--legitSizeMix=1`), `x` = `u` (TCP+UDP) with the same size mix; floods `n300`, `n500`, `n1000` = 300 x 0.2, 500 x 0.12,
  1000 x 0.06 Mb/s (300 B, port 8080, 60 Mb/s in total); crowds `c20u`, `c20t`, `c80u` (flash, no attacker; CDR reference is
  the crowd's own `none` cell).
- **Holm:** 20 distinct contrasts, 9 dropped as identical to zero, 0 merged, 0 survive (one-sided 0.025); R18-1b and R18-2
  hold after Holm (0 of 0 contrasts survive), the other verdicts do not hold.
- **Where the tables live:** supplement `tab:s-r18-spread`, `tab:s-r18-mixed`, `tab:s-r18-crowds`, `tab:s-r18-onset`,
  `tab:s-r18-cells` (`supplement/tables/tableS_r18_*.tex`), section `sec:s-r18`.
- **Verdict wording the paper must keep:** the 82 pps threshold is not shown to survive spreading the flood over 300 to
  1,000 hosts (1 of 6 sets; it equals None at n500 and n1000); campaign 17's copied-size result replicates on new seeds (4 of
  4 sets); a per-source policer at 463 kb/s is not shown to substitute for the threshold (0 of 4); with mixed-size users
  neither the 82 pps nor the 273 pps threshold is shown to stay in the winning set (0 of 4 each); the threshold is not shown
  safe on crowds (0 of 3).
- **Bibliography:** campaign 18 adds no reference.

## Round 17 (added after campaign 17; adds to the round-16, round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-06-p1-round17.md`; analysis `tools/p1_round17_analysis.py`; outputs
`results/p1/p1_round17_{rules,holm}.txt`, `p1_round17_cells.csv`; tables `tools/p1_round17_tables.py`; queue
`tools/run_p1_round17_queue.sh`.

- **Campaign 17, seeds 2401-2430**, n = 30, 196 cells, 5,880 runs (groups `r17t` 36, `r17c` 88, `r17s` 52, `r17x` 20).
  Label form `r17<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>`. Main paper totals now: nine staggered campaigns (9 to 17),
  2,215 cells, 66,450 runs.
- **Names:** Two-level-pps-82 (`thrppsc`: `--defense=twolevel_thr --threshold=3000 --ppsLevel2=1000 --ppsLevel2Low=82`,
  the per-source limit calibrated on the 80 users: 74 pps x 1.1); PPS-82 (`ppsaclc`: the same limit applied from the first
  window, `--threshold=0 --ppsLevel2=82 --ppsLevel2Low=82`); FlowSpec-any (`fsany`); conditions `rto02da` (0.2 s minimum
  RTO plus 40 ms delayed ACK) and `rto02dabuf250` (the same plus 250-packet buffers); populations `U` and `V` = 240 users at
  3x scale (60 Mb/s bottleneck, 3000-packet queue); floods `n60s`, `n100s` = `n60`, `n100` with on/off shaping, `distz3` =
  90 x 2 Mb/s, `ood73` = 300 x 0.6 Mb/s at 1024 B.
- **Holm:** 29 distinct contrasts, 20 dropped as identical to zero, 0 merged, 21 survive (one-sided 0.025); R17-3 does not
  hold after Holm.
- **Where the tables live:** supplement `tab:s-r17-tcp`, `tab:s-r17-cal`, `tab:s-r17-shaped`, `tab:s-r17-scale`,
  `tab:s-r17-cells` (`supplement/tables/tableS_r17_*.tex`), section `sec:s-r17`.
- **Verdict wording the paper must keep:** R15-4 and R16-1 are withdrawn (200 ms delayed-ACK artefact); under Linux-like TCP
  (0.2 s RTO, 40 ms delayed ACK, with and without 250-packet buffers) Two-level beats FQ-host at 8 s and a per-source
  detector wins 30 s and 120 s; a packet-rate limit calibrated on the users (82 pps) matches the forest in 12 of 12 sets and
  needs no trigger, so "only the forest" is not to be written; per-source attribution survives on/off shaping (7 of 8 sets);
  at 3x scale the layered stack and Two-level's 8 s win with TCP users hold, FQ-host's 8 s win with all-UDP users is not
  shown.
- **Bibliography:** campaign 17 adds no reference.

## Round 16 (added after campaign 16; adds to the round-15, round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-05-p1-round16.md`; analysis `tools/p1_round16_analysis.py`; outputs
`results/p1/p1_round16_{rules,holm}.txt`, `p1_round16_cells.csv`; tables `tools/p1_round16_tables.py`; queue
`tools/run_p1_round16_queue.sh`.

- **Campaign 16, seeds 2301-2330**, n = 30, 116 cells, 3,480 runs (groups `r16t` 36, `r16h` 16, `r16n` 64). Label form
  `r16<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>`. Main paper totals now: eight staggered campaigns (9 to 16), 2,019
  cells, 60,570 runs.
- **Names:** FQ-host (64k) = `fqhost64k` (`--defense=fq_host --fqFlows=65536`); FS-any+FQ-host (64k) = `fsanyfq64k`;
  floods `n60` = 60 hosts x 1 Mb/s and `n100` = 100 hosts x 0.6 Mb/s, 300 B on port 8080 (per-host 417 and 250 pps, below
  TL-pps's 515 pps limit); conditions `rto02` (0.2 s minimum RTO) and `rto02buf250` (0.2 s minimum RTO plus 250-packet
  buffers).
- **Holm:** campaign 16 uses the corrected definition (one-sided in the direction of each contrast's own claim;
  identical or negated vectors merged): 23 contrasts, 23 survive. Campaign 15's family is reported in the paper as
  recomputed post hoc: 62 distinct contrasts, all survive (registered family: 82, 47 survived).
- **Where the tables live:** supplement `tab:s-r16-tcp`, `tab:s-r16-hash`, `tab:s-r16-hosts`, `tab:s-r16-cells`
  (`supplement/tables/tableS_r16_*.tex`), section `sec:s-r16`; no new main-paper table.
- **Verdict wording the paper must keep:** with TCP users the per-source detectors win 30 and 120 s attacks with the 1 s
  RTO and with a 0.2 s RTO, but with a 0.2 s RTO and 250-packet buffers FQ-host is the only member at 30 s (Two-level
  beats FQ-host again at 120 s); FQ-host's fall with the number of hosts is not a hash-bucket artefact (65,536 buckets
  change its CDR by at most 0.007) and it is worse than None at 1,000 hosts; TL-pps never fires once each host sends
  below 515 pps (runs identical to None), while Two-level stays best at 60 and 100 hosts except with all-UDP users at
  8 s, where FS-any+FQ-host wins; campaign 15's distz results replicated.
- **Bibliography:** campaign 16 adds no reference.

## Round 15 (added after campaign 15; adds to the round-14 and round-7 blocks, supersedes nothing)

Plan: `docs/plans/2026-12-05-p1-round15.md` (amendment A1 and its correction in section 9); analysis
`tools/p1_round15_analysis.py`; outputs `results/p1/p1_round15_{rules,holm}.txt`, `p1_round15_cells.csv`; tables
`tools/p1_round15_tables.py`.

- **Campaign 15, seeds 2201-2230**, n = 30, 210 cells, 6,300 runs (groups `r15d` 42, `r15c` 53, `r15k` 48, `r15s` 41,
  `r15p` 26). Label form `r15<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>`; `_L120` = 120 s attack (10-130 s, simulation
  152 s). Main paper totals now: seven staggered campaigns (9 to 15), 1,903 cells, 57,090 runs; Holm 82 contrasts, 47 survive.
- **Design count: 20** (the 18 rows of `tab:designs` before campaign 15 plus Port ACL and Port ACL+FQ-host; references
  None and None (10240p) not counted), in six families: queueing, static filter, aggregate, per-source rate, per-source
  forest, layered. The earlier "19" was an off-by-one.
- **Names:** Port ACL (`portacl`, `--defense=portacl`: always on, drops UDP to the victim on ports 80 and 443);
  Port ACL+FQ-host (`portaclfq`); TL-pps in tables = Two-level-pps (`thrpps`); FS-any+FQ-host in tables =
  FlowSpec-any+FQ-host (`fsanyfq`).
- **Conditions (group K):** `rto02` = TCP minimum RTO 0.2 s; `buf250` = bottleneck FIFO and every FQ-CoDel 250 packets;
  `fq1000` = FQ-CoDel limit 1000 packets; default TCP is CUBIC, 1,200 B segments, 1 s minimum RTO.
- **Where the tables live:** `tab:r15dur` (`tables/table_r15_duration.tex`) and `tab:r15scale`
  (`tables/table_r15_scale.tex`, table*) in the main paper; supplement `tab:s-r15-crowd`, `tab:s-r15-tcp`,
  `tab:s-r15-cells` (`supplement/tables/tableS_r15_*.tex`), section `sec:s-r15`. `tab:crowd` (campaign 10) moved from the
  main paper to the supplement (input as `../tables/table_r10_crowd.tex` in `sec:s-r10`; cited as `S-tab:crowd`).
- **Verdict wording the paper must keep:** with all-UDP users the winner on the 300 B port-8080 flood depends on attack
  duration (FQ-host at 8 s, Two-level-pps at 30 and 120 s); Two-level's 8 s win with TCP users holds with the 1 s minimum
  RTO only (inconclusive at 0.2 s, beaten at 0.2 s + 250 packets); FlowSpec-any and the stack drop UDP flash crowds
  (CDR 0.39 and 0.48) and spare only the TCP crowd; the stack stays in W_s^0.02 up to 1,000 hosts; Port ACL+FQ-host is
  not as good as the stack (4/10 non-inferior; the stack beats it on 6/10).
- **Bibliography:** campaign 15 adds no reference.

## Round 14 (added after campaign 14; adds to the round-7 block below, supersedes nothing)

Plan: `docs/plans/2026-12-04-p1-round14.md`; analysis `tools/p1_round14_analysis.py`; outputs
`results/p1/p1_round14_{rules,holm,posthoc}.txt`, `p1_round14_cells.csv`.

- **Campaign 14, seeds 2101-2130**, n = 30, 290 cells, 8,700 runs (groups `r14t` 180, `r14s` 67, `r14l` 43), disjoint from
  every earlier block. Label form `r14<g>_<pop><scen>[_L30]_<design>[_dN]`; `_L30` = 30 s attack (10-40 s, simulation 62 s).
- **Populations** (80 users, 1 Mb/s each): `u` = TCP on 80/443 and UDP on 8080, fixed sizes; `v` = all UDP, fixed sizes;
  `w` = all UDP with `--legitSizeMix=1`.
- **Install latency** `_dN` = `--actDelay=N` (N IDS windows of 1 s); in campaign 14 N = 0, 5, 10 (`_d0` = no delay).
- **Where the tables live:** `tab:r14` (group T, 8 s) and `tab:latency` (group L) are in the main paper; supplement tables
  `tab:s-r14-long`, `tab:s-r14-onset`, `tab:s-r14-posthoc`, `tab:s-r14-cells` (`supplement/tables/tableS_r14_*.tex`);
  supplement section `sec:s-r14` (cited from the main paper as `S-sec:s-r14`). `tab:r13` and `tab:delay` moved from the
  main paper to the supplement (`tableS_r13_main.tex`, `tableS_r13_delay.tex`, in `sec:s-r13`; cited as `S-tab:r13`,
  `S-tab:delay`).

| id | Name | flags |
| :--- | :--- | :--- |
| hl05 | Hashlimit-0.5M (HL-0.5M) | `--defense=hashlimit --hlRate=0.5Mbps` |
| `<design>_d0` / `_d5` / `_d10` | `<design>` with 0 / 5 / 10 windows of install latency | the design's flags plus `--actDelay=N` |

| Metric | Definition |
| :--- | :--- |
| **W_s^{0.02}** | `$W_s^{0.02}$`: best (lowest mean CDR in D11 without None) plus every design whose 95% paired-t CI upper bound of (D - best) is at most +0.02; "beats" = CI of the difference below -0.02. The old W_s is printed beside it. Applied post hoc to campaigns 12 and 13 (`p1_round14_posthoc.txt`, `tab:s-r14-posthoc`) |
| **goodput CDR** | CDR computed from application goodput of legitimate users (victim `PacketSink` `Rx` trace, packets from legitimate source addresses only; excludes TCP retransmissions); columns `legit_goodput_mbps`, `aw_legit_goodput_mbps` |
| **outage** | fraction of 0.5 s attack-window bins in which a run's user throughput is below 50% of the reference run's same bin (same seed, same population and duration); a fraction, 0 to 1 |
| **onset CDR** | CDR over the bins in (10, 12] s of the attack window |
| **steady CDR** | CDR over the bins in (12, end of window] s; negative = users above the reference run |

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
| fsanyfq | FlowSpec-any+FQ-host | fsany (`--defense=flowspec --threshold=3000 --flowspecAnyPort=1`) plus `--innerQdisc=fqhost` |
| `<design>_d2` | `<design>`+2w | the design's flags plus `--actDelay=2` (mitigation takes effect from the third consecutive trigger window; every detector-driven design) |
| fsanyh5 | FlowSpec-any (hold 5) | fsany plus `--flowspecHold=5` |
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

Keys added 2026-12-03 for the campaign-12 revision (each resolved by DOI on Crossref on 2026-12-03; the three
2024-2026 journal keys were already in `refs.bib` as verified entries, Crossref has no abstract for them, so
claims are title-level only):

| key | verification |
| :--- | :--- |
| `shafi2024bccc` | Crossref DOI 10.3390/info15040195 (Information 15(4):195, 2024) |
| `floyd1991phase` | Crossref DOI 10.1145/122419.122421 (ACM SIGCOMM CCR 21(2):26-42, 1991) |
| `mahajan2001redpd` | Crossref DOI 10.1109/icnp.2001.992899 (ICNP 2001, pp. 192-201) |
| `wagner2021united` | Crossref DOI 10.1145/3460120.3485385 (ACM CCS 2021, pp. 970-987) |
| `chen2024excalibur` | Crossref DOI 10.1109/tnet.2023.3281449 (IEEE/ACM ToN) |
| `kumar2025collateral` | Crossref DOI 10.1109/tifs.2024.3516560 (IEEE TIFS) |
| `hasan2026detection2policy` | Crossref DOI 10.1109/tnsm.2026.3701638 (IEEE TNSM) |

Keys added 2026-12-04 for the campaign-13 revision (each resolved by DOI on Crossref on 2026-12-04; Crossref has no
abstract for any of them, so claims are title-level only):

| key | verification |
| :--- | :--- |
| `kumari2009rfc5635` | Crossref DOI 10.17487/RFC5635 (RFC Editor, RFC 5635, 2009) |
| `dietzel2016blackholing` | Crossref DOI 10.1007/978-3-319-30505-9_24 (PAM 2016, LNCS, pp. 319-332) |
| `jonker2018blackholing` | Crossref DOI 10.1145/3278532.3278571 (IMC 2018, pp. 457-463) |
| `pan2000choke` | Crossref DOI 10.1109/infcom.2000.832269 (IEEE INFOCOM 2000, vol. 2, pp. 942-951) |
| `feng2001sfb` | Crossref DOI 10.1109/INFCOM.2001.916648 (IEEE INFOCOM 2001, vol. 3, pp. 1520-1529) |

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
