#!/usr/bin/env bash
# Raspberry Pi 5 / Jetson Orin Nano (Ubuntu/Debian) bare-metal install
set -e
sudo apt-get update && sudo apt-get install -y python3-venv python3-dev libopenblas-dev mosquitto mosquitto-clients tcpdump tcpreplay
python3 -m venv ~/ids-env && source ~/ids-env/bin/activate && pip install -U pip && pip install -r requirements.txt
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))   # live capture without root
echo "start API:    source ~/ids-env/bin/activate && python3 -m detector.api"
echo "start stream: python3 -m detector.detector --iface wlan0 --mqtt localhost --api http://localhost:5000"
echo "Node-RED:     bash <(curl -sL https://raw.githubusercontent.com/node-red/linux-installers/master/deb/update-nodejs-and-nodered) && node-red-start"
