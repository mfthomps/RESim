#!/bin/bash
cd /
ps > /tmp/ps.output
netstat -an > /tmp/netstat.output
ip addr > /tmp/ip_addr.output
dmesg > /tmp/dmsg.output
ls -lR . >/tmp/listing.output
cd /tmp/
tar cf /tmp/artifacts.tar *.output
