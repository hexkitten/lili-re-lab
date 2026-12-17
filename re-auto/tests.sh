#!/bin/bash
# Runs the test set; writes out/test_results.txt
cd /workspace/re-auto
: > out/test_results.txt
for s in ep01_pawprint_doorbell ep02_catnip_caesar ep03_laser_pointer_maze ep04_treat_dispenser ep05_nine_tails_vm vm_crackme3 vm_crackme3_O2 crackme3; do
  ./re-auto samples/$s --deep --ida > out/$s.deep.json 2> out/$s.deep.log
  ./re-auto samples/$s --ida --out out/std_$s > out/$s.std.json 2> out/$s.std.log
done
cp samples/ep02_catnip_caesar /tmp/ep02_upx 2>/dev/null; cp samples/ep02_catnip_caesar scratch/ep02_upx && upx -q -f scratch/ep02_upx >/dev/null 2>&1
./re-auto scratch/ep02_upx --out out/ep02_upx > out/ep02_upx.json 2>&1
./re-auto out/ep02_upx/triage/unpacked_upx --deep --out out/ep02_upx_unpacked > out/ep02_upx_unpacked.json 2>&1
