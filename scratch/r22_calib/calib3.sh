#!/usr/bin/env bash
# Boundary-model inputs (seed 9001, outside every block): per-view packet rates of each flood with the users, even
# four-way split (as campaign 21), views logged and never firing. Outputs scratch/r22_calib/out3/.
set -u
cd /workspace/ns-3-allinone/ns-3-dev
export LD_LIBRARY_PATH=build/lib:${LD_LIBRARY_PATH:-}
BIN=build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default
O=scratch/r22_calib/out3; rm -rf $O; mkdir -p $O
MIM="--evadePort=1 --evadeShape=1"
U="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"
K4="--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50"
VL="--defense=flowspec --threshold=3000 --flowspecAnyPort=1 --ingressViews=1 --viewThreshold=1000000 --viewLog=1"
declare -A F=( [dist]="--numAttackers=30 --attackRate=2Mbps" [oog40]="--numAttackers=40 --attackRate=1.5Mbps $MIM"
  [split15]="--numAttackers=15 --attackRate=4Mbps $MIM" [distz]="--numAttackers=30 --attackRate=2Mbps --evadeSize=1"
  [n100]="--numAttackers=100 --attackRate=0.6Mbps --evadeSize=1" )
for f in "${!F[@]}"; do
  $BIN --scenario=m_u$f --csvPrefix=$O/m_u$f --RngRun=9001 --simTime=20 --round7Csv=1 --attackJitter=2 $U ${F[$f]} $K4 $VL > $O/m_u$f.stdout 2>&1 &
done
wait
echo CALIB3 DONE
