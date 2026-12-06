sudo brctl addbr sim_br0
sudo brctl addif sim_br0 sim_tap0
sudo brctl addif sim_br0 enxe000000108af
sudo brctl stp sim_br0 off
sudo ifconfig sim_tap0 promisc up
sudo ifconfig sim_br0 promisc up
