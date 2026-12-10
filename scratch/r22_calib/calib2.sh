#!/usr/bin/env bash
# campaign-22 calibration part 2 (seed 9001): FlowSpec rate action at 2.5 Mb/s (1.1 x users' peak 300 B-class rate,
# 2.24 Mb/s, from part 1) and uneven splits with triggers that fire. Outputs scratch/r22_calib/out2/.
set -u
cd /workspace/ns-3-allinone/ns-3-dev
export LD_LIBRARY_PATH=build/lib:${LD_LIBRARY_PATH:-}
BIN=build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default
O=scratch/r22_calib/out2; rm -rf $O; mkdir -p $O
SEED=9001
MIM="--evadePort=1 --evadeShape=1"
U="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"
V="--numClients=80 --legitRate=1Mbps --legitTransport=udp"
F_base="--numAttackers=0"
F_dist="--numAttackers=30 --attackRate=2Mbps"
F_distz="--numAttackers=30 --attackRate=2Mbps --evadeSize=1"
F_split15="--numAttackers=15 --attackRate=4Mbps $MIM"
F_n100="--numAttackers=100 --attackRate=0.6Mbps --evadeSize=1"
D_none="--defense=none --threshold=1000"
D_fqhost="--defense=fq_host"
D_fsany="--defense=flowspec --threshold=3000 --flowspecAnyPort=1"
D_fsanyfq="$D_fsany --innerQdisc=fqhost"
RL="--flowspecAction=rate --flowspecRate=2.5Mbps"
K4="--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50"
WW="--accessWeights=4,3,2,1 --attackAccessWeights=4,3,2,1"
WC="--attackAccessWeights=7,1,1,1"
Q="--ingressViews=1 --viewThreshold=750"
H="--ingressViews=1 --viewThresholds=1200,900,600,300"
P="--ingressViews=1"
JOBS=$O/jobs.txt; : > $JOBS
job () { local tag=$1; shift
  echo "$BIN --scenario=$tag --csvPrefix=$O/$tag --RngRun=$SEED --simTime=40 --round7Csv=1 --attackJitter=2 $* > $O/$tag.stdout 2>&1; echo \"$tag rc=\$?\"" >> $JOBS; }
for p in u v; do PP=${p^^}
  # F: dumbbell, 8 s attacks
  job f_${p}base_none ${!PP} $F_base $D_none
  for f in dist distz n100; do FF=F_$f
    job f_${p}${f}_none ${!PP} ${!FF} $D_none
    job f_${p}${f}_fsany ${!PP} ${!FF} $D_fsany
    job f_${p}${f}_fsanyfq ${!PP} ${!FF} $D_fsanyfq
    job f_${p}${f}_fsanyrl ${!PP} ${!FF} $D_fsany $RL
    job f_${p}${f}_fsanyfqrl ${!PP} ${!FF} $D_fsanyfq $RL
  done
  # U: K4 uneven
  job uw_${p}base_none ${!PP} $F_base $D_none $K4 $WW
  job uc_${p}base_none ${!PP} $F_base $D_none $K4 $WC
  for d in "fsany_Q:$D_fsany $Q" "fsany_H:$D_fsany $H" "fsanyfq_Q:$D_fsanyfq $Q" "fsanyfq_H:$D_fsanyfq $H" "fsany_S:$D_fsany"; do
    job uw_${p}base_${d%%:*} ${!PP} $F_base ${d#*:} $K4 $WW
  done
  for f in dist split15; do FF=F_$f
    for d in "none:$D_none" "fsany_S:$D_fsany" "fsanyfq_S:$D_fsanyfq" "fsany_Q:$D_fsany $Q" "fsany_H:$D_fsany $H" "fsanyfq_Q:$D_fsanyfq $Q" "fsanyfq_H:$D_fsanyfq $H"; do
      job uw_${p}${f}_${d%%:*} ${!PP} ${!FF} ${d#*:} $K4 $WW
    done
    for d in "none:$D_none" "fsany_S:$D_fsany" "fsanyfq_S:$D_fsanyfq" "fsany_P:$D_fsany $P" "fsanyfq_P:$D_fsanyfq $P" "fsany_Q:$D_fsany $Q" "fsanyfq_Q:$D_fsanyfq $Q"; do
      job uc_${p}${f}_${d%%:*} ${!PP} ${!FF} ${d#*:} $K4 $WC
    done
  done
done
echo "jobs: $(wc -l < $JOBS)"
xargs -P 8 -I{} bash -c '{}' < $JOBS > $O/rc.txt 2>&1
echo "nonzero rc: $(grep -vc 'rc=0' $O/rc.txt)"
echo CALIB2 DONE
