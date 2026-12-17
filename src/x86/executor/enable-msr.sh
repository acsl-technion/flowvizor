#!/bin/bash

#enable and make performance counters available, run it with sudo
modprobe msr

#enable timed Mwait (bit 31) and disable C3/C1 auto-demotion (bits 25, 26),
sudo bash -c 'modprobe msr; CUR=$(rdmsr 0xe2); NEW=$(printf "%x" $(( (0x$CUR | 0x80000000) & ~0x6000000 ))); wrmsr -a 0xe2 0x$NEW'
