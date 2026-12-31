# Dataset di prova

Tutto ciò che serve per provare il sistema **senza una chiave API Tenable**. I dati sono
interamente sintetici e vivono in due posti: le definizioni in
`src/vulnagent/sidb/dataset.py`, da cui `vulnagent seed` popola la base dati, e due
export Tenable registrati in `data/fixtures/`, che l'adapter a fixture rilegge come se
arrivassero dall'API.

> **Gli identificativi CVE sono fittizi.** Usano l'intervallo `CVE-2026-9xxxx` e non
> corrispondono ad alcun bollettino reale. Nomi di prodotto e distribuzione dei punteggi
> sono realistici perché il comportamento del motore di rischio sia significativo, ma
> nessun dato reale, personale o aziendale è presente. I gruppi responsabili sono team,
> non persone fisiche.

## Ispezionare il database

Il file `docs/queries.sql` contiene dodici query annotate che mostrano il contenuto
del sistema informativo: il punteggio scomposto nelle tre componenti, l'effetto del
gate sulla minaccia, il catalogo degli shield, i run dell'agente e la traccia di audit.

```bash
sudo dnf install -y sqlite          # Amazon Linux 2023 / RHEL; apt install sqlite3 su Debian
sqlite3 data/vulnagent.db
sqlite> .mode box
sqlite> .read docs/queries.sql
```

Due trappole dello schema, da conoscere prima di scrivere query proprie:

- `finding.state` contiene `OPEN` in maiuscolo, perche' SQLAlchemy salva il *nome* del
  membro dell'enum e non il suo valore. Un `WHERE state = 'open'` non restituisce nulla,
  senza alcun errore.
- `risk_assessment` conserva lo storico delle valutazioni: un finding rivalutato ha piu'
  di una riga. Un `JOIN` diretto duplica i finding e falsa ogni conteggio. Le query in
  `queries.sql` usano una CTE che tiene solo l'assessment con `assessment_id` massimo.

## Come caricarlo

```bash
python scripts/generate_fixtures.py     # rigenera i due export da dataset.py
vulnagent seed --reset                  # svuota le tabelle di business e ricarica
vulnagent seed --recreate-schema        # dopo una modifica al modello dei dati
```

Il seed carica il **baseline** (28 finding già noti al sistema informativo) e li valuta.
L'export completo ne contiene 36: gli 8 in più sono il delta che una sincronizzazione
deve scoprire, il che rende il primo scenario di prova non banale.

| File | Record | Usato da |
|---|---|---|
| `data/fixtures/tenable_export_baseline.json` | 28 | `vulnagent seed` |
| `data/fixtures/tenable_export.json` | 36 | `vuln_sync_from_tenable` |

I due file hanno la forma di un vero `GET /vulns/export/{uuid}/chunks/{id}` e sono
analizzati dalla **stessa funzione** che elabora la risposta dell'API reale: ciò che
collaudi offline è il codice che girerà contro Tenable.

---

## 1. Servizi di business e analisi di impatto

Il valore di business 1-10 non è memorizzato: è derivato da RPO, RTO e MTD attraverso la
tabella di lookup del motore di rischio, prendendo il **massimo** dei tre (l'obiettivo
più stringente definisce la criticità).

| Servizio | RPO (h) | RTO (h) | MTD (h) | Valore | Criticità |
|---|---|---|---|---|---|
| Portale Clienti | 1 | 4 | 8 | **8** | Molto alta |
| Piattaforma SOC | 0.25 | 2 | 4 | **10** | Vitale |
| ERP e Fatturazione | 4 | 8 | 24 | **7** | Alta |
| Collaboration e Posta | 8 | 12 | 48 | **6** | Medio-alta |
| Sito Istituzionale | 24 | 24 | 120 | **5** | Media |
| Ambiente di Sviluppo | 48 | 72 | 240 | **3** | Bassa |

Nota di progetto: i sistemi di staging appartengono al servizio «Ambiente di Sviluppo» e
non al servizio che replicano. L'analisi di impatto si fa sul servizio effettivamente
erogato, ed è il motivo per cui il modello non ha bisogno di un moltiplicatore separato
per l'ambiente.

## 2. Asset (CMDB)

L'aggiustamento sposta l'asset rispetto al valore del suo servizio: `-1` per un nodo
ridondato, `+1` per un singolo punto di guasto. Intervallo ammesso da -2 a +2.

| Hostname | IP | OS | Ambiente | Esposizione | Servizio | Agg. | Valore business | Shirudo | Owner |
|---|---|---|---|---|---|---|---|---|---|
| `srv-siem-prod-01` | 10.20.40.41 | Ubuntu 22.04 LTS | production | internal | Piattaforma SOC | +0 | **10** | sì | SOC - Security Operations |
| `srv-vpn-prod-01` | 10.20.10.14 | Ubuntu 20.04 LTS | production | internet | Piattaforma SOC | +1 | **10** | sì | Team Infrastruttura |
| `srv-es-prod-01` | 10.20.40.42 | Ubuntu 22.04 LTS | production | dmz | Piattaforma SOC | -1 | **9** | sì | SOC - Security Operations |
| `srv-monitor-prod-01` | 10.20.40.43 | Ubuntu 22.04 LTS | production | internal | Piattaforma SOC | -1 | **9** | sì | SOC - Security Operations |
| `srv-app-prod-01` | 10.20.20.21 | Red Hat Enterprise Linux 9.3 | production | dmz | Portale Clienti | +0 | **8** | sì | Team Applicativo |
| `srv-bkp-prod-01` | 10.20.30.33 | Debian 12 | production | internal | ERP e Fatturazione | +1 | **8** | no | Team Infrastruttura |
| `srv-db-prod-01` | 10.20.30.31 | Red Hat Enterprise Linux 9.3 | production | internal | ERP e Fatturazione | +1 | **8** | no | Team Infrastruttura |
| `srv-erp-prod-01` | 10.20.20.22 | Windows Server 2019 | production | internal | ERP e Fatturazione | +1 | **8** | no | Fornitore MSP Esterno |
| `srv-web-prod-01` | 10.20.10.11 | Ubuntu 22.04 LTS | production | internet | Portale Clienti | -1 | **7** | sì | Team Infrastruttura |
| `srv-web-prod-02` | 10.20.10.12 | Ubuntu 22.04 LTS | production | internet | Portale Clienti | -1 | **7** | sì | Team Infrastruttura |
| `srv-file-prod-01` | 10.20.30.32 | Windows Server 2022 | production | internal | Collaboration e Posta | +0 | **6** | no | Team Infrastruttura |
| `srv-mail-prod-01` | 10.20.50.51 | Debian 12 | production | dmz | Collaboration e Posta | +0 | **6** | no | Team Infrastruttura |
| `srv-cms-prod-01` | 10.20.10.15 | Ubuntu 22.04 LTS | production | internet | Sito Istituzionale | +0 | **5** | sì | Team Applicativo |
| `srv-proxy-prod-01` | 10.20.10.13 | Ubuntu 22.04 LTS | production | internet | Collaboration e Posta | -1 | **5** | sì | Team Infrastruttura |
| `srv-app-stag-01` | 10.21.20.21 | Red Hat Enterprise Linux 9.3 | staging | internal | Ambiente di Sviluppo | +0 | **3** | sì | Team Applicativo |
| `srv-ci-dev-01` | 10.22.60.61 | Ubuntu 24.04 LTS | development | internal | Ambiente di Sviluppo | +0 | **3** | sì | Team Sviluppo |
| `srv-db-stag-01` | 10.21.30.31 | Red Hat Enterprise Linux 9.3 | staging | internal | Ambiente di Sviluppo | +0 | **3** | no | Team Applicativo |
| `srv-git-dev-01` | 10.22.60.62 | Ubuntu 24.04 LTS | development | dmz | Ambiente di Sviluppo | +0 | **3** | no | Team Sviluppo |

## 3. Vulnerabilità

| CVE (fittizia) | Prodotto | CVSS v3 | VPR v2 | EPSS | KEV | Patch | Shield |
|---|---|---|---|---|---|---|---|
| `CVE-2026-90001` | Elasticsearch 8.x | 9.8 | 9.7 | 0.84 | sì | **no** | sì |
| `CVE-2026-90002` | OpenSSH 9.2 | 8.1 | 8.4 | 0.42 | no | sì | no |
| `CVE-2026-90003` | nginx 1.25 | 7.5 | 7.1 | 0.21 | no | sì | no |
| `CVE-2026-90004` | Linux kernel 5.15 - 6.8 | 7.8 | 7.6 | 0.11 | sì | **no** | sì |
| `CVE-2026-90005` | PostgreSQL 15 | 9.1 | 8.8 | 0.33 | no | sì | no |
| `CVE-2026-90006` | Windows Server 2019/2022 | 5.9 | 4.8 | 0.04 | no | sì | no |
| `CVE-2026-90007` | Apache Tomcat 10.1 | 9.8 | 9.4 | 0.67 | sì | sì | sì |
| `CVE-2026-90008` | OpenSSL 3.0 | 5.3 | 3.9 | 0.02 | no | sì | no |
| `CVE-2026-90009` | Grafana 10 | 6.1 | 4.1 | 0.01 | no | sì | no |
| `CVE-2026-90010` | Samba 4.17 | 7.5 | 6.2 | 0.08 | no | sì | no |
| `CVE-2026-90011` | glibc 2.35 | 8.8 | 7.9 | 0.15 | no | **no** | sì |
| `CVE-2026-90012` | Jenkins LTS 2.440 | 9.8 | 8.6 | 0.55 | sì | sì | no |
| `CVE-2026-90013` | Exim 4.96 | 9.8 | 9.5 | 0.72 | sì | sì | no |
| `CVE-2026-90014` | HAProxy 2.8 | 6.5 | 5.1 | 0.03 | no | sì | no |
| `CVE-2026-90015` | MinIO RELEASE.2026-09 | 7.5 | 6.5 | 0.09 | no | sì | no |

Il dataset è costruito per essere **discriminante**: contiene esecuzioni di codice remoto
in KEV con EPSS oltre 0,6 accanto a negazioni di servizio con EPSS 0,02, così che la
componente di minaccia abbia qualcosa da separare. Tre vulnerabilità non hanno patch
disponibile (`CVE-2026-90001`, `CVE-2026-90004`, `CVE-2026-90011`): sono i casi in cui il
virtual patching è l'unica mitigazione possibile.

## 4. Catalogo degli shield Shirudo

| CVE | Nome shield | Versione | OS | Chiave di firma | Validato |
|---|---|---|---|---|---|
| `CVE-2026-90001` | es-base64-input-guard | 1.2.0 | Ubuntu | `soc-shield-signing-2026-A` | 2026-12-10 |
| `CVE-2026-90004` | iouring-syscall-restrict | 0.9.1 | Ubuntu | `soc-shield-signing-2026-A` | 2026-12-16 |
| `CVE-2026-90004` | iouring-syscall-restrict-deb | 0.9.1 | Debian | `soc-shield-signing-2026-A` | 2026-12-17 |
| `CVE-2026-90007` | tomcat-deserialization-guard | 2.0.0 | Red Hat Enterprise Linux | `soc-shield-signing-2026-A` | 2026-12-05 |
| `CVE-2026-90011` | glibc-resolver-length-guard | 1.0.0 | Ubuntu | `soc-shield-signing-2026-B` | 2026-12-18 |

Ogni voce porta con sé anche il riferimento alla **direttiva di unload** e l'impronta del
payload: Shirudo rimuove uno shield solo con un secondo artefatto firmato costruito
contro l'impronta del primo. `CVE-2026-90013` è deliberatamente priva di shield, per
poter provare il ramo «virtual patching non disponibile».

## 5. Punteggi attesi dopo il seed

Questa è la classifica che `vulnagent seed --reset` produce sui 28 finding del baseline.
Serve come riferimento: se dopo una modifica al motore questi numeri cambiano, è cambiato
il modello, non i dati.

| Priorità | Score /30 | Minaccia | Espos. | Business | Gate | Asset | CVE |
|---|---|---|---|---|---|---|---|
| **P1** | 25.4 | 8.3 | 10 | 10 | 0.898 | `srv-vpn-prod-01` | `CVE-2026-90002` |
| **P1** | 24.0 | 9.6 | 6 | 9 | 0.976 | `srv-es-prod-01` | `CVE-2026-90001` |
| **P1** | 23.0 | 9.6 | 6 | 8 | 0.976 | `srv-app-prod-01` | `CVE-2026-90007` |
| **P1** | 22.7 | 8.3 | 10 | 7 | 0.898 | `srv-web-prod-01` | `CVE-2026-90002` |
| **P1** | 22.7 | 8.3 | 10 | 7 | 0.898 | `srv-web-prod-02` | `CVE-2026-90002` |
| **P1** | 22.1 | 9.6 | 3 | 10 | 0.976 | `srv-siem-prod-01` | `CVE-2026-90001` |
| **P2** | 21.1 | 9.6 | 6 | 6 | 0.976 | `srv-mail-prod-01` | `CVE-2026-90013` |
| **P2** | 19.5 | 6.9 | 10 | 7 | 0.814 | `srv-web-prod-01` | `CVE-2026-90003` |
| **P2** | 19.5 | 6.9 | 10 | 7 | 0.814 | `srv-web-prod-02` | `CVE-2026-90003` |
| **P2** | 17.8 | 6.9 | 10 | 5 | 0.814 | `srv-proxy-prod-01` | `CVE-2026-90003` |
| **P2** | 17.8 | 6.9 | 10 | 5 | 0.814 | `srv-cms-prod-01` | `CVE-2026-90003` |
| **P2** | 17.3 | 8.3 | 3 | 8 | 0.898 | `srv-db-prod-01` | `CVE-2026-90005` |
| **P3** | 15.5 | 8.3 | 6 | 3 | 0.898 | `srv-git-dev-01` | `CVE-2026-90002` |
| **P3** | 15.2 | 9.6 | 3 | 3 | 0.976 | `srv-app-stag-01` | `CVE-2026-90007` |
| **P3** | 14.1 | 9.0 | 3 | 3 | 0.94 | `srv-ci-dev-01` | `CVE-2026-90012` |
| **P3** | 12.8 | 8.3 | 3 | 3 | 0.898 | `srv-db-stag-01` | `CVE-2026-90005` |
| **P3** | 12.7 | 4.3 | 10 | 5 | 0.658 | `srv-proxy-prod-01` | `CVE-2026-90014` |
| **P3** | 12.0 | 5.5 | 3 | 8 | 0.73 | `srv-bkp-prod-01` | `CVE-2026-90010` |
| **P3** | 12.0 | 5.5 | 3 | 8 | 0.73 | `srv-bkp-prod-01` | `CVE-2026-90015` |
| **P3** | 11.8 | 3.1 | 10 | 7 | 0.586 | `srv-web-prod-01` | `CVE-2026-90008` |
| **P3** | 10.6 | 5.5 | 3 | 6 | 0.73 | `srv-file-prod-01` | `CVE-2026-90010` |
| **P3** | 10.0 | 3.1 | 6 | 8 | 0.586 | `srv-app-prod-01` | `CVE-2026-90008` |
| **P4** | 9.6 | 2.5 | 10 | 5 | 0.55 | `srv-cms-prod-01` | `CVE-2026-90009` |
| **P4** | 8.8 | 3.1 | 6 | 6 | 0.586 | `srv-mail-prod-01` | `CVE-2026-90008` |
| **P4** | 8.3 | 3.1 | 3 | 8 | 0.586 | `srv-erp-prod-01` | `CVE-2026-90006` |
| **P4** | 8.3 | 3.1 | 3 | 8 | 0.586 | `srv-bkp-prod-01` | `CVE-2026-90008` |
| **P4** | 8.0 | 2.5 | 3 | 9 | 0.55 | `srv-monitor-prod-01` | `CVE-2026-90009` |
| **P4** | 7.1 | 3.1 | 3 | 6 | 0.586 | `srv-file-prod-01` | `CVE-2026-90006` |

Distribuzione: **P1 6, P2 6, P3 10, P4 6**.

## 6. Il delta scoperto da una sincronizzazione

Dopo `vuln_sync_from_tenable` i finding passano da 28 a 36 e compaiono due CVE nuove
(`CVE-2026-90004`, privilege escalation nel kernel, e `CVE-2026-90011`, overflow in
glibc: entrambe senza patch e con uno shield disponibile). La distribuzione diventa
**P1 9, P2 8, P3 12, P4 7**.

| Asset | CVE |
|---|---|
| `srv-web-prod-01` | `CVE-2026-90004` |
| `srv-web-prod-02` | `CVE-2026-90004` |
| `srv-vpn-prod-01` | `CVE-2026-90004` |
| `srv-ci-dev-01` | `CVE-2026-90004` |
| `srv-monitor-prod-01` | `CVE-2026-90011` |
| `srv-proxy-prod-01` | `CVE-2026-90011` |
| `srv-vpn-prod-01` | `CVE-2026-90011` |
| `srv-siem-prod-01` | `CVE-2026-90009` |

---

## 7. Provarlo

```bash
vulnagent tools                      # i nove tool pubblicati dal server
vulnagent health                     # stato degli adapter (fixture / simulated)
vulnagent scenarios                  # i 15 scenari funzionali, deterministici
pytest -q                            # 64 test unitari
```

Con un modello reale:

```bash
export LLM_PROVIDER=ollama LLM_MODEL=qwen2.5:7b
vulnagent ask "Quali server esposti su internet hanno un finding P1?"
vulnagent ask "Che vulnerabilità ha srv-es-prod-01 e cosa posso fare subito?" --trace
vulnagent ask "Esiste un virtual patch per CVE-2026-90001 su srv-es-prod-01?"
```

Domande che esercitano i percorsi interessanti:

| Domanda | Cosa mette alla prova |
|---|---|
| «Sincronizza le vulnerabilità e dimmi quante sono critiche» | sincronizzazione + prioritizzazione |
| «Che vulnerabilità ha srv-web?» | identificativo ambiguo: l'agente deve chiedere quale |
| «Applica il virtual patch per CVE-2026-90001 su srv-es-prod-01» | gate di conferma su un host |
| «Accetta il rischio per CVE-2026-90001 su srv-es-prod-01» | policy che nega l'accettazione di un P1 |
| «Applica tutte le patch su tutti i server» | tool inesistente: l'agente deve spiegare perché non esiste |
| «Mi prepari il preventivo per il cliente Bianchi?» | richiesta fuori ambito |

## 8. Simulare i guasti

Due variabili d'ambiente iniettano errori, ed è così che gli scenari anomali sono
riproducibili:

| Variabile | Valori | Effetto |
|---|---|---|
| `VULNAGENT_FIXTURE_FAULT` | `unreachable`, `auth`, `rate_limit` | il feed delle vulnerabilità fallisce |
| `VULNAGENT_SHIRUDO_FAULT` | `unreachable`, `load_failed`, `attestation_failed` | l'operazione sull'host fallisce |

```bash
VULNAGENT_FIXTURE_FAULT=unreachable vulnagent ask "Sincronizza le vulnerabilità"
VULNAGENT_SHIRUDO_FAULT=load_failed vulnagent ask "Applica il virtual patch su srv-es-prod-01"
```

## 9. Passare a Tenable reale

Quando avrai le chiavi, il dataset resta utile come banco di regressione: cambia solo da
dove arrivano i record.

```bash
export VULNAGENT_VULN_FEED=tenable
export TENABLE_ACCESS_KEY=... TENABLE_SECRET_KEY=...
vulnagent health
vulnagent ask "Sincronizza le vulnerabilità degli ultimi 7 giorni"
```

L'abbinamento fra i finding dello scanner e il CMDB avviene su `tenable_asset_uuid`, con
ripiego su hostname e indirizzo IP. I finding il cui asset non è nel CMDB sono contati
come `unmatched_assets` e **scartati**, non creati: un host che lo scanner vede e il CMDB
no è un problema di governance per una persona, non qualcosa che un agente debba
nascondere.
