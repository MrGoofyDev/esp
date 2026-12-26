#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <WiFiUdp.h>
#include <EEPROM.h>

static const uint16_t EEPROM_BYTES = 2048;
static const uint8_t MAX_RULES = 8;
static const uint16_t DNS_PORT = 53;
static const uint16_t WEB_PORT = 80;
static const uint32_t DNS_TTL = 60;
static const char *AP_SSID = "ESP-DNS-Setup";
static const char *AP_PASS = "12345678";
static const IPAddress UPSTREAM_DNS(1, 1, 1, 1);

struct Rule {
  char domain[64];
  char ip[16];
  uint16_t port; // Metadata only; DNS does not map ports.
  uint8_t enabled;
};
struct Config {
  uint32_t magic;
  char ssid[33];
  char password[65];
  Rule rules[MAX_RULES];
};
static const uint32_t CONFIG_MAGIC = 0x45445331;

Config cfg;
ESP8266WebServer web(WEB_PORT);
WiFiUDP dnsUdp, upstreamUdp;
bool apActive = false;
uint32_t queries = 0, mapped = 0, forwarded = 0, failed = 0;
uint32_t cacheHits = 0; // Reserved counter; cache is intentionally disabled in the 512KB first build.
uint32_t lastDnsMs = 0;

String htmlEscape(const String &s) {
  String o; o.reserve(s.length() + 8);
  for (size_t i=0;i<s.length();i++) {
    char c=s[i];
    if(c=='&') o += F("&amp;"); else if(c=='<') o += F("&lt;");
    else if(c=='>') o += F("&gt;"); else if(c=='"') o += F("&quot;");
    else if(c=='\'') o += F("&#39;"); else o += c;
  }
  return o;
}
void saveConfig() {
  cfg.magic = CONFIG_MAGIC;
  EEPROM.put(0, cfg);
  EEPROM.commit();
}
void loadConfig() {
  EEPROM.begin(EEPROM_BYTES);
  EEPROM.get(0, cfg);
  if (cfg.magic != CONFIG_MAGIC) {
    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = CONFIG_MAGIC;
    saveConfig();
  }
}
bool validDomain(const char *d) {
  size_t n = strlen(d);
  if (!n || n > 63) return false;
  for (size_t i=0;i<n;i++) {
    char c=d[i];
    if (!(isalnum((unsigned char)c) || c=='.' || c=='-' || c=='*')) return false;
  }
  return true;
}
bool validIPv4(const char *s, IPAddress &ip) {
  return ip.fromString(s);
}
bool wildcardMatch(const char *pattern, const char *host) {
  if (strncmp(pattern, "*.", 2) != 0) return strcasecmp(pattern, host) == 0;
  const char *suffix = pattern + 1; // ".example.com"
  size_t hn = strlen(host), sn = strlen(suffix);
  return hn > sn && strcasecmp(host + hn - sn, suffix) == 0;
}
int findRule(const char *host) {
  for (uint8_t i=0;i<MAX_RULES;i++)
    if (cfg.rules[i].enabled && wildcardMatch(cfg.rules[i].domain, host)) return i;
  return -1;
}
String dashboardPage() {
  String p;
  p.reserve(3800);
  p += F("<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'><meta charset='utf-8'><title>ESP DNS</title><style>body{font:15px Arial;margin:0;background:#101820;color:#eef2f5}main{max-width:850px;margin:auto;padding:18px}section{background:#1c2935;padding:16px;border-radius:12px;margin:12px 0}input,button{padding:10px;margin:4px;border:0;border-radius:7px}input{max-width:95%;background:#edf2f7}button{background:#f4a340;color:#17202a;font-weight:bold}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #40505e;text-align:left;overflow-wrap:anywhere}.muted{color:#aebbc7}</style></head><body><main><h2>ESP8266 DNS Server</h2><p class='muted'>Local DNS dashboard · 512KB firmware profile</p>");
  p += F("<section><h3>Network</h3><p>Wi-Fi: ");
  p += WiFi.status()==WL_CONNECTED ? htmlEscape(WiFi.SSID()) : String("Not connected");
  p += F("</p><p>Device IP: "); p += WiFi.status()==WL_CONNECTED ? WiFi.localIP().toString() : WiFi.softAPIP().toString();
  p += F("</p><form method='post' action='/wifi'><input name='ssid' placeholder='Wi-Fi name' maxlength='32' required><input name='pass' type='password' placeholder='Wi-Fi password' maxlength='64'><button>Save Wi-Fi</button></form></section>");
  p += F("<section><h3>Add / update A record</h3><form method='post' action='/rule'><input name='domain' placeholder='example.com or *.example.com' maxlength='63' required><input name='ip' placeholder='192.168.15.50' required><input name='port' type='number' min='0' max='65535' placeholder='Port (metadata)'><button>Save rule</button></form><p class='muted'>Port is saved for reference only. DNS records do not carry port numbers.</p><table><tr><th>Domain</th><th>IPv4</th><th>Port</th><th>Action</th></tr>");
  for(uint8_t i=0;i<MAX_RULES;i++) if(cfg.rules[i].enabled) {
    p += F("<tr><td>"); p += htmlEscape(cfg.rules[i].domain); p += F("</td><td>"); p += cfg.rules[i].ip;
    p += F("</td><td>"); p += String(cfg.rules[i].port); p += F("</td><td><form method='post' action='/delete'><input type='hidden' name='slot' value='");
    p += String(i); p += F("'><button>Delete</button></form></td></tr>");
  }
  p += F("</table></section><section><h3>DNS statistics</h3><p>Queries: ");
  p += String(queries); p += F(" · Mapped: "); p += String(mapped); p += F(" · Forwarded: "); p += String(forwarded);
  p += F(" · Failed: "); p += String(failed); p += F("</p><p>Upstream DNS: 1.1.1.1:53 (UDP)</p><p class='muted'>DNS cache is disabled in this 512KB build to preserve memory. Statistics reset after reboot.</p></section></main></body></html>");
  return p;
}
void handleRoot(){ web.send(200,"text/html; charset=utf-8",dashboardPage()); }
void handleWifi() {
  String ssid=web.arg("ssid"), pass=web.arg("pass");
  if(!ssid.length() || ssid.length()>32 || pass.length()>64){web.send(400,"text/plain","Invalid Wi-Fi details");return;}
  memset(cfg.ssid,0,sizeof(cfg.ssid)); memset(cfg.password,0,sizeof(cfg.password));
  ssid.toCharArray(cfg.ssid,sizeof(cfg.ssid)); pass.toCharArray(cfg.password,sizeof(cfg.password));
  saveConfig(); web.send(200,"text/html","<p>Saved. ESP will restart and connect to Wi-Fi.</p>");
  delay(500); ESP.restart();
}
void handleRule() {
  String d=web.arg("domain"), s=web.arg("ip"); IPAddress ip;
  if(!validDomain(d.c_str()) || !validIPv4(s.c_str(),ip)){web.send(400,"text/plain","Invalid domain or IPv4 address");return;}
  int slot=-1;
  for(uint8_t i=0;i<MAX_RULES;i++) if(cfg.rules[i].enabled && strcasecmp(cfg.rules[i].domain,d.c_str())==0){slot=i;break;}
  if(slot<0) for(uint8_t i=0;i<MAX_RULES;i++) if(!cfg.rules[i].enabled){slot=i;break;}
  if(slot<0){web.send(507,"text/plain","Rule limit reached (8)");return;}
  Rule &r=cfg.rules[slot]; memset(&r,0,sizeof(r)); d.toCharArray(r.domain,sizeof(r.domain)); s.toCharArray(r.ip,sizeof(r.ip));
  long port=web.arg("port").toInt(); r.port=(port>=0 && port<=65535)?(uint16_t)port:0; r.enabled=1; saveConfig();
  web.sendHeader("Location","/"); web.send(303,"text/plain","Saved");
}
void handleDelete() {
  int slot=web.arg("slot").toInt();
  if(slot<0 || slot>=MAX_RULES){web.send(400,"text/plain","Bad slot");return;}
  memset(&cfg.rules[slot],0,sizeof(Rule)); saveConfig();
  web.sendHeader("Location","/"); web.send(303,"text/plain","Deleted");
}
void startAP() {
  if(apActive) return;
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS, 1, false, 2);
  apActive=true;
}
void connectWiFi() {
  if(!cfg.ssid[0]) { startAP(); return; }
  WiFi.mode(WIFI_AP_STA);
  WiFi.begin(cfg.ssid,cfg.password);
  uint32_t start=millis();
  while(WiFi.status()!=WL_CONNECTED && millis()-start<15000) delay(100);
  if(WiFi.status()==WL_CONNECTED) {
    WiFi.softAPdisconnect(true); apActive=false; WiFi.mode(WIFI_STA);
  } else startAP();
}
bool decodeQName(const uint8_t *pkt, uint16_t len, char *out, size_t outLen, uint16_t &qtype, uint16_t &qclass, uint16_t &qend) {
  if(len<17) return false;
  size_t pos=12, oi=0;
  while(pos<len) {
    uint8_t n=pkt[pos++];
    if(n==0) break;
    if((n&0xC0) || n>63 || pos+n>len) return false;
    if(oi && oi+1<outLen) out[oi++]='.';
    for(uint8_t i=0;i<n;i++) { if(oi+1>=outLen) return false; char c=(char)pkt[pos++]; out[oi++]=c; }
  }
  if(pos+4>len) return false;
  out[oi]=0; qtype=(pkt[pos]<<8)|pkt[pos+1]; qclass=(pkt[pos+2]<<8)|pkt[pos+3]; qend=pos+4;
  return true;
}
void sendMapped(uint8_t *pkt, uint16_t len, uint16_t qend, IPAddress ip, IPAddress client, uint16_t clientPort) {
  if(len+16>512) return;
  pkt[2]=0x81; pkt[3]=0x80; pkt[6]=0; pkt[7]=1; pkt[8]=0; pkt[9]=0; pkt[10]=0; pkt[11]=0;
  uint16_t p=len;
  pkt[p++]=0xC0; pkt[p++]=0x0C;
  pkt[p++]=0; pkt[p++]=1; pkt[p++]=0; pkt[p++]=1;
  pkt[p++]=0; pkt[p++]=0; pkt[p++]=0; pkt[p++]=(uint8_t)DNS_TTL;
  pkt[p++]=0; pkt[p++]=4;
  for(uint8_t i=0;i<4;i++) pkt[p++]=ip[i];
  dnsUdp.beginPacket(client,clientPort); dnsUdp.write(pkt,p); dnsUdp.endPacket();
}
void handleDns() {
  int packetSize=dnsUdp.parsePacket();
  if(packetSize<=0) return;
  uint8_t packet[512]; int n=dnsUdp.read(packet,sizeof(packet));
  if(n<12) return;
  queries++; lastDnsMs=millis();
  IPAddress client=dnsUdp.remoteIP(); uint16_t clientPort=dnsUdp.remotePort();
  char host[128]; uint16_t qt=0,qc=0,qend=0;
  if(!decodeQName(packet,n,host,sizeof(host),qt,qc,qend) || qc!=1) { failed++; return; }
  for(size_t i=0;host[i];i++) host[i]=(char)tolower((unsigned char)host[i]);
  int ri=(qt==1)?findRule(host):-1;
  if(ri>=0) {
    IPAddress ip; if(ip.fromString(cfg.rules[ri].ip)){ mapped++; sendMapped(packet,n,qend,ip,client,clientPort); return; }
  }
  // Forward unchanged DNS query to Cloudflare over UDP/53.
  forwarded++;
  upstreamUdp.begin(0);
  if(!upstreamUdp.beginPacket(UPSTREAM_DNS,DNS_PORT) || upstreamUdp.write(packet,n)!=(size_t)n || !upstreamUdp.endPacket()) { failed++; upstreamUdp.stop(); return; }
  uint32_t started=millis(); bool sent=false;
  while(millis()-started<1000) {
    int sz=upstreamUdp.parsePacket();
    if(sz>0) {
      int got=upstreamUdp.read(packet,sizeof(packet));
      if(got>=12) { dnsUdp.beginPacket(client,clientPort); dnsUdp.write(packet,got); dnsUdp.endPacket(); sent=true; }
      break;
    }
    delay(1); yield();
  }
  upstreamUdp.stop(); if(!sent) failed++;
}
void setupWeb() {
  web.on("/",HTTP_GET,handleRoot);
  web.on("/wifi",HTTP_POST,handleWifi);
  web.on("/rule",HTTP_POST,handleRule);
  web.on("/delete",HTTP_POST,handleDelete);
  web.onNotFound([](){web.send(404,"text/plain","Not found");});
  web.begin();
}
void setup() {
  Serial.begin(115200); delay(50);
  loadConfig(); WiFi.persistent(false); WiFi.setAutoReconnect(true); connectWiFi();
  setupWeb(); dnsUdp.begin(DNS_PORT);
  Serial.println(); Serial.println(F("ESP8266 DNS starting"));
  if(WiFi.status()==WL_CONNECTED) Serial.println(WiFi.localIP());
  else Serial.println(WiFi.softAPIP());
}
void loop() {
  web.handleClient(); handleDns();
  if(cfg.ssid[0] && WiFi.status()!=WL_CONNECTED && !apActive) startAP();
  yield();
}
