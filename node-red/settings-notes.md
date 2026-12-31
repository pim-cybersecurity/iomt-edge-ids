# Node-RED dashboard
Import `flows.json` (Menu → Import). Palette requirements: `node-red-dashboard`, `node-red-node-ui-table`.
MQTT broker node points to host `mosquitto` (docker-compose). When running Node-RED directly on the Pi, change it to `localhost`.
The *notify* node is a debug placeholder: replace with `node-red-contrib-line-notify`, an e-mail node, or a syslog node for the hospital SOC.
Dashboard URL: http://<gateway>:1880/ui
