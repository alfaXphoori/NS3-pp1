#!/usr/bin/env bash
# campaign-16 harness change: child FqCoDel takes --fqFlows. Old vs new binary on seed 1901 (not the campaign block).
set -u
cd /workspace/ns-3-allinone/ns-3-dev
export LD_LIBRARY_PATH=build/lib:${LD_LIBRARY_PATH:-}
NEW=build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default
OLD=/tmp/lab7_old
O=/tmp/r16id; rm -rf $O; mkdir -p $O
U="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"
DZ="--numAttackers=30 --attackRate=2Mbps --evadeSize=1 --attackJitter=2"
FS="--defense=flowspec --threshold=3000 --flowspecAnyPort=1 --innerQdisc=fqhost"
run () { local b=$1 tag=$2; shift 2; $b --scenario=x --csvPrefix=$O/$tag --RngRun=1901 --simTime=40 --round7Csv=1 "$@" > /dev/null 2>&1; echo "$tag rc=$?"; }
run $OLD A_old $U $DZ $FS
run $NEW A_new $U $DZ $FS
run $OLD B_old $U $DZ --defense=fq_host --fqFlows=65536
run $NEW B_new $U $DZ --defense=fq_host --fqFlows=65536
run $NEW C_new $U $DZ $FS --fqFlows=65536
for t in A B; do for k in summary timeseries; do cmp -s $O/${t}_old_$k.csv $O/${t}_new_$k.csv && echo "$t $k byte-identical" || echo "$t $k DIFFERS"; done; done
cmp -s $O/A_new_timeseries.csv $O/C_new_timeseries.csv && echo "C: --fqFlows=65536 has NO effect on fsanyfq (unexpected)" || echo "C: --fqFlows=65536 changes fsanyfq output (flag reaches the child FqCoDel)"
