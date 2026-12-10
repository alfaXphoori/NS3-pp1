#!/usr/bin/env bash
# campaign-22 calibration, seed 9001 only (outside every seed block). Run inside ns3_container from the ns-3-dev root.
# Outputs under scratch/r22_calib/out/ (scratch/labs is the repo's labs/; scratch/r22_calib is the repo's scratch/r22_calib).
set -u
cd /workspace/ns-3-allinone/ns-3-dev
export LD_LIBRARY_PATH=build/lib:${LD_LIBRARY_PATH:-}
BIN=build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default
O=scratch/r22_calib/out; rm -rf $O; mkdir -p $O
SEED=9001
MIM="--evadePort=1 --evadeShape=1"
U="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"
V="--numClients=80 --legitRate=1Mbps --legitTransport=udp"
F_base="--numAttackers=0"
F_dist="--numAttackers=30 --attackRate=2Mbps"
F_distz="--numAttackers=30 --attackRate=2Mbps --evadeSize=1"
F_oog40="--numAttackers=40 --attackRate=1.5Mbps $MIM"
F_split15="--numAttackers=15 --attackRate=4Mbps $MIM"
F_n100="--numAttackers=100 --attackRate=0.6Mbps --evadeSize=1"
D_none="--defense=none --threshold=1000"
D_fqhost="--defense=fq_host"
D_fsany="--defense=flowspec --threshold=3000 --flowspecAnyPort=1"
D_fsanyfq="$D_fsany --innerQdisc=fqhost"
D_thrppsc="--defense=twolevel_thr --threshold=3000 --ppsLevel2=1000 --ppsLevel2Low=82 --lambda=1.0 --lambdaStep=0 --decisionKey=srcip"
D_ppsaclc="--defense=twolevel_thr --threshold=0 --ppsLevel2=82 --ppsLevel2Low=82 --lambda=1.0 --lambdaStep=0 --decisionKey=srcip"
K4="--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50"
L30="--attackStop=40"
JOBS=$O/jobs.txt; : > $JOBS
job () { # tag simtime flags...
  local tag=$1 st=$2; shift 2
  echo "$BIN --scenario=$tag --csvPrefix=$O/$tag --RngRun=$SEED --simTime=$st --round7Csv=1 --attackJitter=2 $* > $O/$tag.stdout 2>&1; echo \"$tag rc=\$?\"" >> $JOBS
}
# C1: users' traffic per length (feature rows), dumbbell, no attack
for p in u v; do P=${p^^}; job c1_${p}base 40 ${!P} $F_base $D_none --featureCsv=$O/c1_${p}base_feat.csv; done
# C2: sampled telemetry, dumbbell, 30 s attacks
for p in u v; do P=${p^^}
  job c2_${p}base_none 62 ${!P} $F_base $D_none $L30
  for f in dist oog40 split15 distz n100; do F=F_$f
    for d in none fqhost ppsaclc; do D=D_$d; job c2_${p}${f}_${d} 62 ${!P} ${!F} ${!D} $L30; done
    for d in fsany fsanyfq thrppsc; do D=D_$d
      job c2_${p}${f}_${d}_n1 62 ${!P} ${!F} ${!D} $L30
      job c2_${p}${f}_${d}_n100 62 ${!P} ${!F} ${!D} $L30 --telemetrySample=100
      job c2_${p}${f}_${d}_n1000 62 ${!P} ${!F} ${!D} $L30 --telemetrySample=1000
      job c2_${p}${f}_${d}_n1000w5 62 ${!P} ${!F} ${!D} $L30 --telemetrySample=1000 --idsWindow=5
    done
  done
  for d in fsany thrppsc; do D=D_$d
    for m in "n100:--telemetrySample=100" "n1000:--telemetrySample=1000" "n1000w5:--telemetrySample=1000 --idsWindow=5"; do
      job c2_${p}base_${d}_${m%%:*} 62 ${!P} $F_base ${!D} $L30 ${m#*:}
    done
  done
done
# C3: uneven splits, K4 views, per-view rates logged (trigger far above any rate: views never fire)
VL="--ingressViews=1 --viewThreshold=1000000 --viewLog=1"
for p in u v; do P=${p^^}
  job c3_${p}base_w4321 40 ${!P} $F_base $D_fsany $K4 $VL --accessWeights=4,3,2,1
  job c3_${p}base_even 40 ${!P} $F_base $D_fsany $K4 $VL
  for f in dist split15; do F=F_$f
    job c3_${p}${f}_a7111 40 ${!P} ${!F} $D_fsany $K4 $VL --attackAccessWeights=7,1,1,1
    job c3_${p}${f}_w4321 40 ${!P} ${!F} $D_fsany $K4 $VL --accessWeights=4,3,2,1 --attackAccessWeights=4,3,2,1
  done
done
echo "jobs: $(wc -l < $JOBS)"
xargs -P 8 -I{} bash -c '{}' < $JOBS > $O/rc.txt 2>&1
echo "nonzero rc: $(grep -vc 'rc=0' $O/rc.txt)"
echo CALIB DONE
