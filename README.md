# ESP8266 Custom DNS Server

A small ESP8266 DNS forwarder with a local web dashboard, Wi-Fi setup AP, editable A-record overrides, wildcard subdomain matching, query counters, and Cloudflare DNS forwarding.

## Important 512KB profile limitations

This repository currently targets a **512KB flash layout** because that is the capacity supplied for the target board. Confirm the physical flash size before flashing. Many NodeMCU ESP8266 V3 boards have 4MB flash; a 512KB image is not interchangeable with a 4MB partition layout.

To keep the firmware within the small flash budget, this first profile:
- Embeds the dashboard in firmware; no separate filesystem image is needed.
- Stores Wi-Fi credentials and up to 8 DNS rules in EEPROM emulation.
- Forwards unmatched DNS queries to 1.1.1.1 over UDP port 53.
- Supports local A records and `*.example.com` wildcard rules (wildcards do not match the apex).
- Stores the custom port as display-only metadata; DNS does not map ports.
- Keeps counters in RAM; they reset on reboot.
- Does **not** implement DNS caching in this 512KB profile.
- Has no dashboard login. Anyone on the same LAN can change its DNS rules.

## Setup

1. Push to GitHub; GitHub Actions builds the firmware.
2. Download the `esp8266-dns-512kb-firmware` artifact from the successful workflow run.
3. Flash `firmware.bin` with ESP Web Tools in Chrome/Edge. Do not guess the flash address; use the tool's ESP8266 firmware flashing flow and the build's matching 512KB layout.
4. On first boot, connect to Wi-Fi AP `ESP-DNS-Setup`, password `12345678`.
5. Open `http://192.168.4.1`, enter the home Wi-Fi credentials, and save.
6. After it joins the router, open its LAN IP shown by the router's client list.

## Router DNS

Configure the router's DHCP-advertised primary DNS address as the ESP8266's stable LAN IP. Do not set 1.1.1.1 as a secondary DNS if you need clients to consistently use custom rules, because clients may choose either resolver. The ESP8266 itself forwards unmatched queries to 1.1.1.1.

## Build locally

```sh
pip install platformio
pio run -e esp8266_512k
```

Physical Wi-Fi/router/DNS testing still needs the actual board and router. GitHub Actions can verify compilation, not real hardware behavior.
