/* ESP32-WROOM32 IoMT sensor node for the Edge IDS prototype.
 * Publishes vitals JSON to MQTT topic iomt/vitals/<device>. If a sensor is absent the sketch
 * falls back to realistic simulated values so the dashboard demo works out of the box.
 * Serial command 'F' starts a 20 s publish flood (DoS-like test traffic), 'N' returns to normal.
 * Libraries: WiFi, PubSubClient, Wire; optional: SparkFun MAX3010x, Adafruit MLX90614, OneWire + DallasTemperature. */
#include <WiFi.h>
#include <PubSubClient.h>
#include <Wire.h>
const char* WIFI_SSID = "YOUR_SSID"; const char* WIFI_PASS = "YOUR_PASS";
const char* MQTT_HOST = "192.168.1.10"; const int MQTT_PORT = 1883; const char* DEVICE = "esp32-ward-01";
WiFiClient espClient; PubSubClient mqtt(espClient);
bool flood = false; unsigned long floodUntil = 0;
float rnd(float mu, float sd) { return mu + sd * ((float)random(-1000, 1000) / 1000.0); }
void connectMqtt() { while (!mqtt.connected()) { if (mqtt.connect(DEVICE)) break; delay(1000); } }
void setup() {
  Serial.begin(115200); Wire.begin();
  WiFi.begin(WIFI_SSID, WIFI_PASS); while (WiFi.status() != WL_CONNECTED) { delay(300); }
  mqtt.setServer(MQTT_HOST, MQTT_PORT); connectMqtt();
  Serial.println("ready: send F for flood test, N for normal");
}
void loop() {
  if (!mqtt.connected()) connectMqtt(); mqtt.loop();
  if (Serial.available()) { char c = Serial.read(); if (c == 'F') { flood = true; floodUntil = millis() + 20000; } if (c == 'N') flood = false; }
  if (flood && millis() > floodUntil) flood = false;
  char topic[64]; snprintf(topic, sizeof(topic), "iomt/vitals/%s", DEVICE);
  if (flood) { mqtt.publish(topic, "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"); delay(2); return; }
  // TODO: replace simulated values with MAX30102 (SpO2/HR), MLX90614 or DS18B20 (temp), AD8232 (ECG RR) readings
  char payload[160];
  snprintf(payload, sizeof(payload), "{\"device\":\"%s\",\"ts\":%lu,\"spo2\":%.1f,\"hr\":%d,\"temp_c\":%.2f,\"ecg_rr_ms\":%d}",
           DEVICE, millis() / 1000, rnd(97.0, 0.8), (int)rnd(76, 4), rnd(36.7, 0.2), (int)rnd(790, 25));
  mqtt.publish(topic, payload); delay(1000);
}
