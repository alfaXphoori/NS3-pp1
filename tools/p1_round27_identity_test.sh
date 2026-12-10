cd /workspace/ns-3-allinone/ns-3-dev
B="--defense=flowspec --threshold=3000 --flowspecAnyPort=1 --ingressViews=1 --flowspecHold=5 --numAttackers=15 --attackRate=4Mbps --numClients=80 --legitRate=1Mbps --legitTransport=udp --evadePort=1 --evadeShape=1 --attackJitter=2 --accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50 --attackAccessWeights=7,1,1,1 --modelFile=results/p1/ids_model_adv.txt --simTime=40 --round7Csv=1 --RngRun=3091"
P=results/p1/p1_round27_identity
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --scenario=own --csvPrefix=$P" >/dev/null 2>&1
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --flowspecScope=global --remoteDelay=100 --scenario=r100 --csvPrefix=$P" >/dev/null 2>&1
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --flowspecScope=global --scenario=glob --csvPrefix=$P" >/dev/null 2>&1
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --flowspecScope=global --remoteDelay=1 --scenario=r1 --csvPrefix=$P" >/dev/null 2>&1
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --flowspecScope=global --remoteDelay=2 --scenario=r2 --csvPrefix=$P" >/dev/null 2>&1
./ns3 run --no-build "scratch/labs/lab7_closed_loop_ids $B --remoteDelay=1 --scenario=bad --csvPrefix=$P" 2>&1 | grep -i remoteDelay
