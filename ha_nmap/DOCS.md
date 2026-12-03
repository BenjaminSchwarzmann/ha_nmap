# HomeRadar – Dokumentation

## Voraussetzungen

- Home Assistant OS mit Apps/Add-ons
- Router-Routen und Firewall-Freigaben zu den zu scannenden Netzen
- Ein Home-Assistant-Long-Lived-Access-Token

## Einrichtung

1. Repository `https://github.com/BenjaminSchwarzmann/ha_nmap` in Home Assistant unter **Einstellungen → Apps → App-Store → ⋮ → Repositories** hinzufügen.
2. App **HomeRadar** installieren.
3. In der App-Konfiguration die Home-Assistant-URL und den Token eintragen.
4. Ziele prüfen und App starten.

Den Token ausschließlich lokal in der App-Konfiguration hinterlegen – niemals in GitHub einchecken.

## Optionen

| Option | Standard | Bedeutung |
|---|---|---|
| `home_assistant_url` | `http://192.168.4.50:8123` | URL von Home Assistant |
| `long_lived_token` | leer | Long-Lived Access Token |
| `auto_detect` | `true` | Direkt an Host-Interfaces gebundene private IPv4-Netze erkennen |
| `manual_targets` | Netze 192.168.1.0/24 bis 192.168.10.0/24 | Zusätzliche CIDR-Ziele |
| `scan_time` | `03:15` | Tägliche lokale Scanzeit, HH:MM |
| `scan_on_start` | `true` | Beim Start einmal scannen |
| `top_ports` | `100` | Anzahl häufig verwendeter TCP-Ports |
| `ports` | leer | Alternative explizite Portliste, z. B. `22,80,443,445` |
| `timing` | `3` | Nmap Timing Template T0–T5 |
| `create_host_sensors` | `true` | Sensor je Host erzeugen |
| `delete_sensors` | `false` | Einmalig alle von HomeRadar angelegten Sensor-Zustände löschen; Scan wird dabei übersprungen |
| `aggregate_entity` | `sensor.netzwerk_ports` | Aggregierter Sensor |
| `host_entity_prefix` | `sensor.nmap` | Präfix der Host-Sensoren |

Wenn `ports` gesetzt ist, wird `top_ports` ignoriert.

## Netzwerkerkennung

Automatische Erkennung findet nur IPv4-Subnetze, die an Interfaces gebunden sind, welche im Netzwerk-Namespace des Apps sichtbar sind. Mit Host-Netzwerkmodus ist dies üblicherweise das LAN-Interface des HA-Hosts. Weitere geroutete Netze müssen in `manual_targets` eingetragen werden.

Ein Default-Gateway beweist nicht, dass andere Subnetze erreichbar sind. Der Router benötigt passende Rückrouten und Firewall-Regeln. Beginne mit einem erreichbaren /24-Netz und erweitere die Liste anschließend.

Nur private IPv4-Netze werden akzeptiert. Netze größer als /16 werden aus Sicherheits- und Laufzeitgründen abgewiesen. Öffentliche IP-Adressen und IPv6 werden nicht gescannt.

## Sensoren

- `sensor.netzwerk_ports`: Zustand = Anzahl gefundener Hosts mit offenen Ports.
- `sensor.nmap_192_168_4_1`: Beispiel eines Host-Sensors; Zustand = Anzahl offener Ports dieses Hosts.

Attribute des aggregierten Sensors: `hosts`, `scanned_at`, `scanned_networks`, `total_hosts`, `total_open_ports`, `scan_method`.

Die App schreibt Zustände über die Home-Assistant-REST-API. Dadurch entstehen keine Einträge im Device Registry.

### Von HomeRadar angelegte Sensoren löschen

1. In der HomeRadar-Konfiguration `delete_sensors` auf `true` setzen und speichern.
2. HomeRadar starten. In diesem Modus wird kein Nmap-Scan ausgeführt.
3. Die App listet und löscht den aggregierten Sensor aus `aggregate_entity` sowie alle Sensor-Zustände, deren Entity-ID mit `host_entity_prefix` plus Unterstrich beginnt.
4. Nach der Meldung `Cleanup finished` `delete_sensors` wieder auf `false` setzen und HomeRadar erneut starten.

Der Bereinigungsmodus entfernt nur die von HomeRadar verwalteten Zustände über die REST-API. Andere Sensoren bleiben unangetastet. Von der REST-API gesetzte Zustände können bei einem Neustart von Home Assistant Core verschwinden; ein erneuter Scan stellt sie wieder her. Nach einem Core-Neustart kann die App manuell neu gestartet werden, um nicht bis zum nächsten täglichen Lauf zu warten.

Die von Nmap angezeigten Dienstnamen stammen aus der Nmap-Portdatenbank und sind keine verlässliche Identifikation der tatsächlich laufenden Software.

## Laufzeit und Sicherheit

Der Scan nutzt TCP Connect (`-sT`) und benötigt daher keine Raw-Socket- oder NET_RAW-Berechtigung. `-Pn` überspringt Host-Discovery und prüft die gewählten Ports auf allen Adressen im Zielnetz; große Netze können deshalb lange dauern.

Scanne ausschließlich Netze und Geräte, für die du eine ausdrückliche Berechtigung hast.
