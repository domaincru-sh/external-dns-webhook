# external-dns-Webhook für domaincrush

[external-dns](https://github.com/kubernetes-sigs/external-dns) legt DNS-Einträge für Ingresses, Services und Gateway-Routen eines Kubernetes-Clusters automatisch an. Dieser Webhook-Provider schreibt sie in die DNS-Zonen Ihrer Domains bei [domaincrush](https://domaincru.sh).

Er läuft als Sidecar im external-dns-Pod und spricht mit der domaincrush-API (`https://api.domaincru.sh/v1`).

## Voraussetzungen

- Domains bei domaincrush, deren DNS bei domaincrush liegt (Nameserver `ns1.domaincru.sh` / `ns2.domaincru.sh`)
- Ein **API-Token mit der Berechtigung „DNS“**: domaincru.sh → Dashboard → API-Tokens → Neues Token, Haken bei „DNS“ setzen. Das Token darf dann die Domainliste lesen und DNS-Einträge ändern, sonst nichts (keine Bestellungen, Rechnungen oder Kontoeinstellungen).
- external-dns ab v0.15 (Webhook-Protokoll v1), getestet mit v0.24

## Installation mit Helm

```sh
kubectl create namespace external-dns
kubectl -n external-dns create secret generic domaincrush --from-literal=api-token=dcr_...

helm repo add external-dns https://kubernetes-sigs.github.io/external-dns/
helm upgrade --install external-dns external-dns/external-dns \
  -n external-dns -f examples/values.yaml
```

[`examples/values.yaml`](examples/values.yaml) enthält alles Nötige; passen Sie Domain, `txtOwnerId` und die Image-Version an.

Danach genügt zum Beispiel ein Ingress mit `host: app.example.de` – external-dns legt `app.example.de A <Ingress-IP>` an und hält den Eintrag aktuell.

## Konfiguration

Umgebungsvariablen des Webhook-Containers:

| Variable | Standard | Bedeutung |
| --- | --- | --- |
| `DOMAINCRUSH_API_TOKEN` | – (Pflicht) | API-Token (`dcr_…`) mit Berechtigung „DNS“ |
| `DOMAIN_FILTER` | alle Domains | Kommagetrennte Domains, die verwaltet werden dürfen (inkl. Subdomains) |
| `EXCLUDE_DOMAINS` | – | Kommagetrennte Domains/Subdomains, die nie angefasst werden |
| `DEFAULT_TTL` | `300` | TTL in Sekunden für Einträge ohne eigene TTL |
| `ZONE_CACHE_TTL` | `5m` | Wie lange die Domainliste zwischengespeichert wird |
| `DRY_RUN` | `false` | Änderungen nur protokollieren, nicht ausführen |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | Text | `json` für JSON-Logs |
| `WEBHOOK_ADDR` | `127.0.0.1:8888` | Adresse der Webhook-API (nur für external-dns im selben Pod) |
| `HEALTH_ADDR` | `:8080` | `/healthz` (läuft) und `/readyz` (Domainliste geladen) |
| `DOMAINCRUSH_API_URL` | `https://api.domaincru.sh/v1` | API-Adresse |

Eine TTL pro Eintrag setzen Sie wie gewohnt mit der Annotation `external-dns.alpha.kubernetes.io/ttl`.

## Was Sie wissen sollten

- **Einträge an der Domain selbst** (`example.de`, nicht `www.example.de`) brauchen `--txt-prefix=extdns-%{record_type}.` (Helm: `txtPrefix`). Ohne diesen Präfix legt external-dns seinen Besitz-Eintrag unter `a-example.de` an. Der liegt außerhalb der Zone, der Webhook lehnt die Änderung deshalb mit einer Fehlermeldung ab.
- **Bestehende Einträge bleiben unberührt.** external-dns ändert und löscht nur Einträge, die es selbst angelegt hat. Es erkennt sie an den TXT-Einträgen mit `heritage=external-dns`. Von Hand angelegte Einträge, E-Mail-Einträge und automatische Webspace-Einträge fasst es nicht an.
- **Unterstützte Typen:** A, AAAA, CNAME, TXT, MX, SRV, NS. Andere Typen ignoriert der Webhook mit einer Warnung.
- **Neue Domains** erkennt der Webhook ohne Neustart: Die Domainliste wird alle `ZONE_CACHE_TTL` neu geladen, und sofort, sobald ein Eintrag zu keiner bekannten Domain passt.
- **Rate-Limit:** Die API erlaubt 100 Schreibzugriffe pro Minute. Bei großen Änderungen wartet der Webhook (HTTP 429, `Retry-After`) und arbeitet den Rest danach ab. Setzen Sie `--webhook-provider-write-timeout=60s`, damit external-dns lange genug wartet.
- **Ungültige Änderungen werden vollständig abgelehnt.** Ein Ziel außerhalb Ihrer Domains oder eine ungültige Adresse lässt die ganze Änderung scheitern, bevor irgendetwas geschrieben wird. external-dns meldet dann nur `failed to apply changes with code 500`, den Grund finden Sie im Log des Webhook-Containers: `kubectl -n external-dns logs deploy/external-dns -c webhook`.
- **Fremde Einträge am selben Namen blockieren.** external-dns legt an einem Namen nichts an, an dem schon ein Eintrag eines verwalteten Typs liegt, der ihm nicht gehört. Mit den Standardtypen (A, AAAA, CNAME) stören SPF- oder MX-Einträge an `example.de` nicht. Nehmen Sie TXT oder MX in `--managed-record-types` auf, blockieren sie aber einen A-Eintrag für `example.de`.

## Entwicklung

```sh
go test ./...                    # Webhook (nur Standardbibliothek)
cd compat && go test ./...       # echter external-dns-Controller gegen den Webhook
docker build -t external-dns-webhook .
```

Lokal gegen die echte API:

```sh
DOMAINCRUSH_API_TOKEN=dcr_... DRY_RUN=true WEBHOOK_ADDR=127.0.0.1:8888 go run .
curl -H 'Accept: application/external.dns.webhook+json;version=1' localhost:8888/records
```

Dieses Verzeichnis wird aus dem domaincru.sh-Monorepo (`integrations/external-dns-webhook/`) nach [domaincru-sh/external-dns-webhook](https://github.com/domaincru-sh/external-dns-webhook) gespiegelt. Änderungen bitte im Monorepo machen.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
