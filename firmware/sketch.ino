#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <OneWire.h>
#include <DallasTemperature.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <time.h>
#include <stdio.h>
#include <string.h>

// Вбудований у прошивку ESP32 пул кореневих сертифікатів CA (включно з DigiCert Global Root G2)
// для повної криптографічної перевірки TLS-сертифіката io.adafruit.com:8883
extern const uint8_t rootca_crt_bundle_start[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t rootca_crt_bundle_end[]   asm("_binary_x509_crt_bundle_end");

// === Конфігурація Wi-Fi та Adafruit IO (MQTTS / TLS 8883) ===
const char* WIFI_SSID       = "Wokwi-GUEST";
const char* WIFI_PASSWORD   = "";
const char* AIO_SERVER      = "io.adafruit.com";
const uint16_t AIO_PORT     = 8883;  // Шифроване з'єднання TLS (MQTTS)
const char* AIO_USERNAME    = "nazarii_pzir";
const char* AIO_KEY         = "key";

const char* TOPIC_TELEMETRY = "nazarii_pzir/feeds/transit-telemetry";
const char* TOPIC_CMD       = "nazarii_pzir/feeds/transit-command";
const char* TOPIC_ACK       = "nazarii_pzir/feeds/transit-ack";
const char* DEVICE_ID       = "transit-27";

// === Апаратні виводи ===
constexpr uint8_t PIN_ONE_WIRE  = 4;  // Шина 1-Wire (DS18B20 DQ + підтяжка 4,7 кОм)
constexpr uint8_t PIN_ALARM_LED = 2;  // Світлодіод індикації порушення (+ резистор 220 Ом)

// === Таймінги неблокуючої машини станів ===
constexpr unsigned long SAMPLE_INTERVAL_MS        = 5000UL;
constexpr unsigned long WIFI_RETRY_INTERVAL_MS    = 5000UL;
constexpr unsigned long MQTT_RETRY_INTERVAL_MS    = 3000UL;
constexpr unsigned long OFFLINE_FLUSH_INTERVAL_MS = 600UL;

// === Ємність енергонезалежної історії команд та офлайн-буфера ===
constexpr size_t CMD_HISTORY_SIZE       = 16;
constexpr size_t OFFLINE_QUEUE_CAPACITY = 32;
constexpr size_t TELEMETRY_PAYLOAD_MAX  = 360;

OneWire oneWire(PIN_ONE_WIRE);
DallasTemperature sensors(&oneWire);
WiFiClientSecure wifiClient;
PubSubClient mqttClient(wifiClient);
Preferences prefs;

// Стан тривоги та історія виконаних command_id (дублюються в NVS)
bool alarmState = false;
String executedCommands[CMD_HISTORY_SIZE];
uint8_t cmdHistoryIdx = 0;

// Кільцевий офлайн-буфер вимірювань на випадок втрати Wi-Fi або MQTT
struct TelemetryRecord {
  char payload[TELEMETRY_PAYLOAD_MAX];
};
TelemetryRecord offlineQueue[OFFLINE_QUEUE_CAPACITY];
size_t offlineHead  = 0;
size_t offlineTail  = 0;
size_t offlineCount = 0;

// Неблокуючі таймери
unsigned long lastSampleMs       = 0;
unsigned long lastWifiAttemptMs  = 0;
unsigned long lastMqttAttemptMs  = 0;
unsigned long lastOfflineFlushMs = 0;
bool wasWifiConnected            = false;
bool ntpConfigured               = false;
bool forceImmediateSample        = true;

// Генерація UUID v4 за допомогою апаратного RNG ESP32
String generateUuidV4() {
  uint32_t r0 = esp_random();
  uint32_t r1 = esp_random();
  uint32_t r2 = esp_random();
  uint32_t r3 = esp_random();

  uint16_t timeHiAndVer = (uint16_t)((r1 & 0x0FFFU) | 0x4000U);
  uint16_t clkSeqHi     = (uint16_t)(((r2 >> 16) & 0x3FFFU) | 0x8000U);

  char buf[37];
  snprintf(
      buf,
      sizeof(buf),
      "%08x-%04x-%04x-%04x-%04x%08x",
      r0,
      (uint16_t)(r1 >> 16),
      timeHiAndVer,
      clkSeqHi,
      (uint16_t)(r2 & 0xFFFFU),
      r3
  );
  return String(buf);
}

bool isTimeSynced() {
  return time(nullptr) >= 1700000000L;
}

String getUtcIsoNow() {
  time_t now = time(nullptr);
  struct tm timeinfo;
  gmtime_r(&now, &timeinfo);
  char buf[25];
  strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &timeinfo);
  return String(buf);
}

// Детермінований парсинг ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ") у Unix epoch (секунди)
bool parseIso8601Utc(const char* isoStr, time_t& outEpoch) {
  if (isoStr == nullptr || strlen(isoStr) != 20) {
    return false;
  }
  int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
  char zChar = '\0';
  if (sscanf(isoStr, "%4d-%2d-%2dT%2d:%2d:%2d%c",
             &year, &month, &day, &hour, &minute, &second, &zChar) != 7) {
    return false;
  }
  if (zChar != 'Z' || year < 2020 || month < 1 || month > 12 ||
      day < 1 || day > 31 || hour < 0 || hour > 23 ||
      minute < 0 || minute > 59 || second < 0 || second > 60) {
    return false;
  }

  int y = year - (month <= 2 ? 1 : 0);
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153U * (unsigned)(month + (month > 2 ? -3 : 9)) + 2U) / 5U + (unsigned)day - 1U;
  const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  const int64_t daysSinceEpoch = (int64_t)era * 146097LL + (int64_t)doe - 719468LL;

  outEpoch = (time_t)(daysSinceEpoch * 86400LL + (int64_t)hour * 3600LL +
                      (int64_t)minute * 60LL + (int64_t)second);
  return true;
}

// === Робота з енергонезалежною пам'яттю NVS ===
void loadStateFromNvs() {
  prefs.begin("transit_v27", false);
  alarmState = prefs.getBool("alarm_state", false);
  cmdHistoryIdx = prefs.getUChar("cmd_idx", 0) % CMD_HISTORY_SIZE;
  for (size_t i = 0; i < CMD_HISTORY_SIZE; i++) {
    char key[12];
    snprintf(key, sizeof(key), "cmd_%u", (unsigned)i);
    executedCommands[i] = prefs.getString(key, "");
  }
}

void persistAlarmState(bool state) {
  prefs.putBool("alarm_state", state);
}

bool isCommandExecuted(const String& cmdId) {
  for (size_t i = 0; i < CMD_HISTORY_SIZE; i++) {
    if (executedCommands[i] == cmdId) {
      return true;
    }
  }
  return false;
}

void recordCommandExecuted(const String& cmdId) {
  executedCommands[cmdHistoryIdx] = cmdId;
  char key[12];
  snprintf(key, sizeof(key), "cmd_%u", (unsigned)cmdHistoryIdx);
  prefs.putString(key, cmdId);
  cmdHistoryIdx = (cmdHistoryIdx + 1) % CMD_HISTORY_SIZE;
  prefs.putUChar("cmd_idx", cmdHistoryIdx);
}

// === Кільцевий офлайн-буфер телеметрії ===
void enqueueOfflineTelemetry(const char* payload) {
  if (offlineCount == OFFLINE_QUEUE_CAPACITY) {
    offlineHead = (offlineHead + 1) % OFFLINE_QUEUE_CAPACITY;
    offlineCount--;
    Serial.println("[OFFLINE BUFFER] Ring buffer full, dropped oldest sample");
  }
  strncpy(offlineQueue[offlineTail].payload, payload, TELEMETRY_PAYLOAD_MAX - 1);
  offlineQueue[offlineTail].payload[TELEMETRY_PAYLOAD_MAX - 1] = '\0';
  offlineTail = (offlineTail + 1) % OFFLINE_QUEUE_CAPACITY;
  offlineCount++;
  Serial.printf("[OFFLINE BUFFER] Queued telemetry (buffered=%u/%u)\n",
                (unsigned)offlineCount, (unsigned)OFFLINE_QUEUE_CAPACITY);
}

bool publishWrappedPayload(const char* topic, const char* innerJson) {
  JsonDocument wrapper;
  wrapper["value"] = innerJson;
  char outBuf[440];
  size_t len = serializeJson(wrapper, outBuf, sizeof(outBuf));
  if (len == 0 || len >= sizeof(outBuf)) {
    return false;
  }
  return mqttClient.publish(topic, outBuf);
}

void flushOfflineQueue() {
  if (!mqttClient.connected() || offlineCount == 0) {
    return;
  }
  unsigned long now = millis();
  if (now - lastOfflineFlushMs < OFFLINE_FLUSH_INTERVAL_MS) {
    return;
  }
  lastOfflineFlushMs = now;

  const char* nextPayload = offlineQueue[offlineHead].payload;
  if (publishWrappedPayload(TOPIC_TELEMETRY, nextPayload)) {
    offlineHead = (offlineHead + 1) % OFFLINE_QUEUE_CAPACITY;
    offlineCount--;
    Serial.printf("[OFFLINE FLUSH] Delivered buffered sample (remaining=%u)\n",
                  (unsigned)offlineCount);
  }
}

// === Підтвердження виконання команди (із передачею фактичного стану виходу LED) ===
void publishAck(const String& commandId, const char* status) {
  bool actualLed = (digitalRead(PIN_ALARM_LED) == HIGH);

  JsonDocument ackDoc;
  ackDoc["command_id"] = commandId;
  ackDoc["device_id"]  = DEVICE_ID;
  ackDoc["status"]     = status;
  ackDoc["led_state"]  = actualLed;
  ackDoc["ack_at"]     = isTimeSynced() ? getUtcIsoNow() : "1970-01-01T00:00:00Z";

  char ackJson[256];
  serializeJson(ackDoc, ackJson, sizeof(ackJson));

  if (mqttClient.connected() && publishWrappedPayload(TOPIC_ACK, ackJson)) {
    Serial.printf("[ACK SENT] %s\n", ackJson);
  } else {
    Serial.printf("[ACK FAILED] MQTT offline for command_id=%s\n", commandId.c_str());
  }
}

// === Валідація та виконання команд керування ===
void mqttCallback(char* topic, byte* payload, unsigned int length) {
  if (String(topic) != TOPIC_CMD) {
    return;
  }

  JsonDocument doc;
  DeserializationError err = deserializeJson(doc, payload, length);
  if (err) {
    Serial.printf("[CMD REJECTED] JSON parse error: %s\n", err.c_str());
    return;
  }

  if (doc["value"].is<const char*>()) {
    const char* inner = doc["value"];
    DeserializationError innerErr = deserializeJson(doc, inner);
    if (innerErr) {
      Serial.printf("[CMD REJECTED] Inner JSON parse error: %s\n", innerErr.c_str());
      return;
    }
  }

  const char* cmdIdRaw     = doc["command_id"] | "";
  const char* targetDevRaw = doc["device_id"]  | "";
  const char* actionRaw    = doc["action"]     | "";
  const char* issuedAtRaw  = doc["issued_at"]  | "";
  const char* expiresAtRaw = doc["expires_at"] | "";

  String commandId = String(cmdIdRaw);
  String targetDev = String(targetDevRaw);
  String action    = String(actionRaw);

  if (commandId.isEmpty() || targetDev.isEmpty() || action.isEmpty() ||
      strlen(issuedAtRaw) == 0 || strlen(expiresAtRaw) == 0) {
    Serial.println("[CMD REJECTED] Missing required fields (command_id/device_id/action/issued_at/expires_at)");
    return;
  }

  if (targetDev != DEVICE_ID) {
    Serial.printf("[CMD REJECTED] Target mismatch: got '%s', expected '%s'\n",
                  targetDev.c_str(), DEVICE_ID);
    return;
  }

  time_t issuedEpoch = 0;
  time_t expiresEpoch = 0;
  if (!parseIso8601Utc(issuedAtRaw, issuedEpoch) ||
      !parseIso8601Utc(expiresAtRaw, expiresEpoch) ||
      expiresEpoch < issuedEpoch) {
    Serial.printf("[CMD REJECTED] Invalid issued_at/expires_at for %s\n", commandId.c_str());
    return;
  }

  if (isTimeSynced()) {
    time_t nowEpoch = time(nullptr);
    if (issuedEpoch > nowEpoch + 30) {
      Serial.printf("[CMD REJECTED] Command %s issued_at is in the future\n", commandId.c_str());
      return;
    }
    if (nowEpoch > expiresEpoch) {
      Serial.printf("[CMD EXPIRED] Command %s expired at %s (now=%s)\n",
                    commandId.c_str(), expiresAtRaw, getUtcIsoNow().c_str());
      publishAck(commandId, "expired");
      return;
    }
  }

  if (isCommandExecuted(commandId)) {
    Serial.printf("[CMD DUPLICATE] %s already persisted in NVS -> re-sending ACK\n",
                  commandId.c_str());
    publishAck(commandId, "applied");
    return;
  }

  if (action == "alarm_on") {
    digitalWrite(PIN_ALARM_LED, HIGH);
    alarmState = (digitalRead(PIN_ALARM_LED) == HIGH);
    persistAlarmState(alarmState);
    recordCommandExecuted(commandId);
    Serial.printf("[CMD APPLIED] %s -> alarm_on (GPIO2=%d, saved to NVS)\n",
                  commandId.c_str(), alarmState ? 1 : 0);
    publishAck(commandId, "applied");
  } else if (action == "alarm_off") {
    digitalWrite(PIN_ALARM_LED, LOW);
    alarmState = (digitalRead(PIN_ALARM_LED) == HIGH);
    persistAlarmState(alarmState);
    recordCommandExecuted(commandId);
    Serial.printf("[CMD APPLIED] %s -> alarm_off (GPIO2=%d, saved to NVS)\n",
                  commandId.c_str(), alarmState ? 1 : 0);
    publishAck(commandId, "applied");
  } else {
    Serial.printf("[CMD REJECTED] Unsupported action '%s'\n", action.c_str());
  }
}

// === Неблокуюче керування Wi-Fi, NTP та MQTTS ===
void maintainNetworkNonBlocking() {
  unsigned long now = millis();

  if (WiFi.status() != WL_CONNECTED) {
    wasWifiConnected = false;
    if (now - lastWifiAttemptMs >= WIFI_RETRY_INTERVAL_MS) {
      lastWifiAttemptMs = now;
      Serial.println("[WIFI] Connecting (non-blocking)...");
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD, 6);
    }
    return;
  }

  if (!wasWifiConnected) {
    wasWifiConnected = true;
    Serial.printf("[WIFI] Connected, IP: %s\n", WiFi.localIP().toString().c_str());
    if (!ntpConfigured) {
      configTime(0, 0, "pool.ntp.org", "time.nist.gov");
      ntpConfigured = true;
    }
  }

  if (!isTimeSynced()) {
    return;
  }

  if (!mqttClient.connected()) {
    if (now - lastMqttAttemptMs >= MQTT_RETRY_INTERVAL_MS) {
      lastMqttAttemptMs = now;
      String clientId = String("esp32-") + DEVICE_ID + "-" + String((uint32_t)esp_random(), HEX);
      Serial.printf("[MQTT] Connecting via TLS to %s:%u...\n", AIO_SERVER, AIO_PORT);
      if (mqttClient.connect(clientId.c_str(), AIO_USERNAME, AIO_KEY)) {
        Serial.println("[MQTT] Connected (TLS 8883)");
        mqttClient.subscribe(TOPIC_CMD, 1);
        forceImmediateSample = true;
      } else {
        Serial.printf("[MQTT] Connect failed, rc=%d (retry in %lus)\n",
                      mqttClient.state(), MQTT_RETRY_INTERVAL_MS / 1000UL);
      }
    }
  }
}

void sampleAndSendTelemetry() {
  sensors.requestTemperatures();
  float tempC = sensors.getTempCByIndex(0);

  if (tempC == DEVICE_DISCONNECTED_C || tempC == 85.0f || tempC < -55.0f || tempC > 125.0f) {
    Serial.println("[SENSOR ERROR] DS18B20 invalid or disconnected reading");
    return;
  }

  if (!isTimeSynced()) {
    Serial.println("[NTP] Waiting for UTC sync before stamping telemetry");
    return;
  }

  bool actualLed = (digitalRead(PIN_ALARM_LED) == HIGH);

  JsonDocument doc;
  doc["schema_version"] = 1;
  doc["event_id"]       = generateUuidV4();
  doc["device_id"]      = DEVICE_ID;
  doc["observed_at"]    = getUtcIsoNow();
  doc["metric"]         = "temperature";
  doc["value"]          = roundf(tempC * 100.0f) / 100.0f;
  doc["unit"]           = "C";
  doc["source"]         = "simulated";
  doc["led_state"]      = actualLed;

  char innerJson[TELEMETRY_PAYLOAD_MAX];
  serializeJson(doc, innerJson, sizeof(innerJson));

  if (mqttClient.connected() && offlineCount == 0) {
    if (publishWrappedPayload(TOPIC_TELEMETRY, innerJson)) {
      Serial.printf("[TELEMETRY SENT] %s\n", innerJson);
    } else {
      enqueueOfflineTelemetry(innerJson);
    }
  } else {
    enqueueOfflineTelemetry(innerJson);
  }
}

void setup() {
  Serial.begin(115200);

  loadStateFromNvs();
  pinMode(PIN_ALARM_LED, OUTPUT);
  digitalWrite(PIN_ALARM_LED, alarmState ? HIGH : LOW);
  Serial.printf("[BOOT RESTORE] Restored alarm_state=%s, GPIO2=%d\n",
                alarmState ? "true" : "false",
                digitalRead(PIN_ALARM_LED));

  sensors.begin();
  sensors.setResolution(12);

#if defined(ESP_ARDUINO_VERSION_MAJOR) && (ESP_ARDUINO_VERSION_MAJOR >= 3)
  wifiClient.setCACertBundle(rootca_crt_bundle_start, rootca_crt_bundle_end - rootca_crt_bundle_start);
#elif defined(ESP_ARDUINO_VERSION_MAJOR)
  wifiClient.setCACertBundle(rootca_crt_bundle_start);
#endif

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD, 6);
  lastWifiAttemptMs = millis();

  mqttClient.setServer(AIO_SERVER, AIO_PORT);
  mqttClient.setBufferSize(768);
  mqttClient.setCallback(mqttCallback);
}

void loop() {
  maintainNetworkNonBlocking();

  if (mqttClient.connected()) {
    mqttClient.loop();
    flushOfflineQueue();
  }

  unsigned long now = millis();
  if (forceImmediateSample || (now - lastSampleMs >= SAMPLE_INTERVAL_MS)) {
    forceImmediateSample = false;
    lastSampleMs = now;
    sampleAndSendTelemetry();
  }
}
