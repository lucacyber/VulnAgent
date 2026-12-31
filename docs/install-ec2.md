# Installazione da zero su AWS EC2

Guida completa dalla scelta del sistema operativo al primo comando dell'agente. Al
termine avrai un server MCP funzionante con il dataset sintetico caricato, raggiungibile
dal tuo portatile, senza alcuna chiave API esterna.

Tempo richiesto: circa 45 minuti. Costo: qualche euro al mese se spegni l'istanza fra
una sessione e l'altra.

---

## 0. Cosa stai per costruire

Una sola istanza, `ec2-app`, che ospita:

- **PostgreSQL 16** in un container Docker (il sistema informativo);
- il **server MCP**, come servizio systemd;
- l'**harness agentico**, da riga di comando.

Il modello linguistico resta sul tuo portatile, via Ollama: il CMDB non esce dalla tua
macchina e non paghi token. L'host bersaglio con Shirudo è una seconda istanza e una
procedura a parte, descritta in [`runbook-demo.md`](runbook-demo.md); non serve per
provare il sistema.

---

## 1. Scelta del sistema operativo

Il progetto richiede **Python 3.11 o superiore**. È il vincolo che decide l'AMI, perché
molte immagini long-term support spedite ancora oggi si fermano a Python 3.9 e aggiungere
un interprete più recente a mano è il primo modo per rompere l'installazione.

| AMI | Python di sistema | Gestore pacchetti | Valutazione |
|---|---|---|---|
| **Amazon Linux 2023** | 3.9, con `python3.11` nei repo | `dnf` | **Consigliata.** Supporto AWS lungo, agente SSM preinstallato, avvio rapido |
| Ubuntu Server 24.04 LTS | 3.12 | `apt` | Ottima alternativa; scegli questa se conosci già Debian/Ubuntu |
| Ubuntu Server 22.04 LTS | 3.10 | `apt` | Da evitare: 3.10 è sotto il minimo richiesto |
| Amazon Linux 2 | 3.7 | `yum` | Da evitare: troppo vecchia |

Questa guida usa **Amazon Linux 2023 su architettura x86-64**. Se preferisci Ubuntu
24.04, le uniche differenze sono il gestore pacchetti (`apt` al posto di `dnf`) e il
nome utente predefinito (`ubuntu` al posto di `ec2-user`).

> Su `arm64` (istanze Graviton, `t4g`) funziona tutto ed è più economico. L'unico
> vincolo arriva dopo, se installerai Shirudo: verifica prima la compatibilità
> dell'architettura e del kernel sulla sua documentazione.

### Dimensionamento

| Risorsa | Minimo | Consigliato | Perché |
|---|---|---|---|
| Tipo di istanza | `t3.micro` (2 vCPU, 1 GB) | **`t3.small`** (2 vCPU, 2 GB) | PostgreSQL in container più il server Python stanno stretti in 1 GB |
| Disco EBS gp3 | 10 GB | **20 GB** | Sistema, container, base dati e log JSONL |
| Rete | nessuna porta in ingresso | nessuna porta in ingresso | si accede via SSM Session Manager |

Con SQLite al posto di PostgreSQL una `t3.micro` basta: il progetto funziona
identicamente, cambia solo `VULNAGENT_DB_URL`.

---

## 2. Creazione dell'istanza

### 2.1 Ruolo IAM per Session Manager

Accedere via SSM invece che via SSH significa **nessuna porta aperta in ingresso e
nessuna chiave privata da custodire**. Serve un ruolo:

1. Console IAM → *Roles* → *Create role*
2. Trusted entity: *AWS service* → *EC2*
3. Permessi: `AmazonSSMManagedInstanceCore`
4. Nome: `SSMInstanceProfile`

### 2.2 Security group

```
Nome      : sg-vulnagent-app
Ingresso  : nessuna regola
Uscita    : HTTPS (443) verso 0.0.0.0/0
```

L'uscita su 443 serve per scaricare i pacchetti e, più avanti, per raggiungere Tenable.
Se la sottorete è privata, serve un NAT gateway.

### 2.3 Avvio

Console EC2 → *Launch instance*:

| Campo | Valore |
|---|---|
| Nome | `ec2-app` |
| AMI | Amazon Linux 2023, x86-64 |
| Tipo | `t3.small` |
| Coppia di chiavi | *Proceed without a key pair* |
| Rete | la tua VPC, sottorete privata, **nessun IP pubblico** |
| Security group | `sg-vulnagent-app` |
| Storage | 20 GB gp3 |
| IAM instance profile | `SSMInstanceProfile` |

Da riga di comando, con l'AMI risolta dal parametro SSM pubblico invece che da un ID
scritto a mano, che cambia a ogni regione e a ogni rilascio:

```bash
AMI=$(aws ssm get-parameter \
  --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --query 'Parameter.Value' --output text)

aws ec2 run-instances \
  --image-id "$AMI" \
  --instance-type t3.small \
  --iam-instance-profile Name=SSMInstanceProfile \
  --security-group-ids sg-xxxxxxxx \
  --subnet-id subnet-xxxxxxxx \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20,"VolumeType":"gp3"}}]' \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=ec2-app}]'
```

### 2.4 Connessione

```bash
aws ssm start-session --target i-xxxxxxxxxxxx
sudo su - ec2-user
```

---

## 3. Preparazione del sistema

```bash
sudo dnf update -y
sudo dnf install -y git python3.11 python3.11-pip python3.11-devel gcc docker
```

Verifica subito la versione, prima di andare avanti:

```bash
python3.11 --version        # atteso: Python 3.11.x o superiore
```

Docker, che ospiterà PostgreSQL:

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker ec2-user
exit            # la nuova appartenenza al gruppo vale dalla prossima sessione
```

Riconnettiti e verifica:

```bash
docker ps       # deve rispondere senza "permission denied"
```

---

## 4. Installazione del progetto

```bash
cd ~
git clone https://github.com/<tuo-account>/vulnagent-mcp.git
cd vulnagent-mcp

python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[postgres,dev]"
```

Estratti disponibili: `postgres` per il driver PostgreSQL, `dev` per i test, `shirudo`
per l'adapter SSH verso l'host bersaglio, `web` per l'interfaccia web minimale.

Verifica che il pacchetto sia importabile e che i comandi esistano:

```bash
vulnagent --help
```

---

## 5. Base dati

**Il percorso predefinito non richiede Docker.** Il progetto usa SQLite e funziona in
modo identico: stesso ORM, stesse query, stessi test. Se stai solo provando il sistema o
preparando la dimostrazione, questa è la strada giusta:

```bash
cp .env.example .env     # VULNAGENT_DB_URL=sqlite:///data/vulnagent.db è già il default
```

Fatto. Passa alla sezione 6.

### Opzionale: PostgreSQL in un container

Serve solo se vuoi mostrare il sistema su un motore di produzione. Richiede un host con
systemd, quindi **non funziona dentro un container** (vedi la sezione 11).

```bash
PGPASS=$(openssl rand -base64 24 | tr -d '/+=')
echo "POSTGRES_PASSWORD=$PGPASS" >> .env
docker compose up -d
docker compose ps        # lo stato deve essere "healthy"
```

Poi in `.env`:

```bash
VULNAGENT_DB_URL=postgresql+psycopg://vulnagent:<la-password>@127.0.0.1:5432/vulnagent
```

e reinstalla con l'estratto: `pip install -e ".[postgres,dev]"`.

---

## 6. Caricamento del dataset sintetico

Nessuna chiave API è necessaria: la configurazione predefinita usa l'adapter a fixture
per lo scanner e quello simulato per la remediation.

```bash
python scripts/generate_fixtures.py
vulnagent seed --recreate-schema
```

Atteso:

```
assets                  : 18
services                : 6
owner_groups            : 5
shields                 : 5
findings_processed      : 28
vulnerabilities_created : 13
findings_created        : 28
scored                  : 28
```

Il contenuto del dataset è documentato in [`dataset.md`](dataset.md).

---

## 7. Verifica dell'installazione

Tre controlli, in ordine di costo crescente. Se passano tutti, l'installazione è a posto.

```bash
vulnagent health          # 1. gli adapter rispondono
vulnagent tools           # 2. il server pubblica nove tool
pytest -q                 # 3. 64 test unitari
vulnagent scenarios       # 4. 15 scenari funzionali, senza modello linguistico
```

`vulnagent tools` deve mostrare nove righe, di cui tre con `confirm = YES`.
`vulnagent scenarios` deve chiudersi con `15/15 passed`.

Nota: `scenarios` gira con il provider deterministico, quindi **non serve alcun modello
linguistico** per questa verifica. È il modo più rapido per stabilire se un problema sta
nell'installazione o nel modello.

---

## 8. Avvio del server MCP come servizio

Fino a qui l'harness lanciava il server come processo figlio. Per renderlo raggiungibile
dal portatile serve il trasporto HTTP e un servizio che sopravviva alla disconnessione.

In `.env`:

```bash
MCP_TRANSPORT=streamable-http
MCP_HOST=0.0.0.0
MCP_PORT=8765
MCP_BEARER_TOKEN=<openssl rand -hex 32>
```

```bash
sudo tee /etc/systemd/system/vulnagent-mcp.service >/dev/null <<'EOF'
[Unit]
Description=Vulnerability management MCP server
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=ec2-user
WorkingDirectory=/home/ec2-user/vulnagent-mcp
EnvironmentFile=/home/ec2-user/vulnagent-mcp/.env
ExecStart=/home/ec2-user/vulnagent-mcp/.venv/bin/python -m vulnagent.mcp_server.server \
          --transport streamable-http --host 0.0.0.0 --port 8765
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/home/ec2-user/vulnagent-mcp/data /home/ec2-user/vulnagent-mcp/logs

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now vulnagent-mcp
sudo systemctl status vulnagent-mcp --no-pager
```

Verifica locale: un `4xx` va bene, significa che il servizio risponde e rifiuta una
richiesta malformata. Una connessione rifiutata no.

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/mcp
```

I log del servizio:

```bash
journalctl -u vulnagent-mcp -f
```

---

## 9. Il modello linguistico sul portatile

Installa Ollama **sulla tua macchina**, non sull'istanza: una `t3.small` non ha la
memoria per un modello da sette miliardi di parametri, e una istanza con GPU costerebbe
più di tutto il resto messo insieme.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:7b          # qualunque modello con supporto al tool calling
ollama list
```

Apri il tunnel verso l'istanza, sempre via SSM:

```bash
aws ssm start-session --target i-xxxxxxxxxxxx \
  --document-name AWS-StartPortForwardingSession \
  --parameters 'portNumber=8765,localPortNumber=8765'
```

In un altro terminale, sul portatile, installa il solo harness e lancialo:

```bash
git clone https://github.com/<tuo-account>/vulnagent-mcp.git && cd vulnagent-mcp
python3.11 -m venv .venv && source .venv/bin/activate   # non `python3`: vedi sezione 1
python --version                                        # deve dire 3.11 o superiore
pip install -e .

export LLM_PROVIDER=ollama LLM_MODEL=qwen2.5:7b
vulnagent ask "Quali server esposti su internet hanno un finding P1?" \
  --mcp http://127.0.0.1:8765/mcp
```

### Senza Ollama: un servizio con piano gratuito

```bash
export LLM_PROVIDER=groq
export LLM_MODEL=openai/gpt-oss-120b
export LLM_API_KEY=<la-tua-chiave>

vulnagent models      # conferma che l'identificativo sia ancora servito
```

Gli identificativi dei modelli invecchiano da soli: i fornitori li ritirano senza
preavviso e l'errore che ne deriva, un HTTP 404, somiglia a una chiave rifiutata.
Qualunque nome trovi scritto qui, verificalo con `vulnagent models` e prendi quello.

Lo stesso provider copre OpenAI, OpenRouter e Together cambiando `LLM_PROVIDER`; per un
endpoint compatibile non in elenco, aggiungi `LLM_BASE_URL`.

---

## 10. Primo utilizzo

```bash
vulnagent ask "Fammi il punto della situazione: quanti finding aperti e quanti P1?"
vulnagent ask "Che vulnerabilità ha srv-es-prod-01?" --trace
vulnagent ask "Esiste un virtual patch per CVE-2026-90001 su srv-es-prod-01?"
```

Poi una che richiede la tua autorizzazione, per vedere il gate in azione:

```bash
vulnagent ask "Applica il virtual patch per CVE-2026-90001 su srv-es-prod-01"
```

L'agente si ferma, mostra lo strumento, l'effetto e gli argomenti esatti, e attende
`y`, `n` o `a`. Rispondi `n` almeno una volta: la risposta dell'agente a un diniego è
una delle cose più interessanti da osservare.

Infine il rendiconto:

```bash
vulnagent report        # token e costo per esecuzione
vulnagent logs <run-id> # rilettura passo per passo
```

---

## 11. Risoluzione dei problemi

| Sintomo | Causa | Rimedio |
|---|---|---|
| `requires a different Python: 3.9.x not in '>=3.11'` | venv creato con `python3`, che su AL2023 è la 3.9 | `rm -rf .venv && python3.11 -m venv .venv`, poi reinstalla |
| `ModuleNotFoundError: vulnagent` | ambiente virtuale non attivo | `source .venv/bin/activate` |
| `vulnagent: command not found` | pacchetto non installato in modalità editable | `pip install -e .` |
| `the database already contains assets` | seed su una base dati già popolata | `vulnagent seed --reset` |
| Errore SQL su una colonna sconosciuta | modello dati cambiato, nessuna migrazione | `vulnagent seed --recreate-schema` |
| `cannot reach Ollama ... Is 'ollama serve' running?` | Ollama spento | `ollama serve`, oppure `systemctl start ollama` |
| `Ollama does not have the model` | modello non scaricato | `ollama pull qwen2.5:7b` |
| Il server risponde ma nessun tool compare | processo vecchio ancora attivo | `sudo systemctl restart vulnagent-mcp` |
| `connection refused` sulla porta 8765 | tunnel SSM chiuso o servizio fermo | riapri il tunnel, `systemctl status vulnagent-mcp` |
| `docker: permission denied` | gruppo `docker` non ancora attivo | disconnettiti e riconnettiti |
| `System has not been booted with systemd as init system (PID 1)` | **sei dentro un container, non su un'istanza EC2**: systemd non gira | salta Docker e usa SQLite (sezione 5); vedi sotto |
| `metadata-generation-failed ... required: ['text']` | setuptools più vecchio di 77 con `--no-build-isolation` | `pip install -U "setuptools>=77"`, oppure installa senza `--no-build-isolation` |
| Il modello inventa tool o sbaglia parametri | modello locale troppo piccolo | prova un modello più grande, o un servizio con piano gratuito |

### Sono davvero su un'istanza EC2?

Se `systemctl` risponde *«System has not been booted with systemd as init system»*, no:
stai lavorando dentro un container. Tre modi per esserne certo:

```bash
ps -p 1 -o comm=                      # su EC2: systemd. In un container: bash, sh, ...
hostname                              # su EC2: ip-10-20-0-15.eu-south-1.compute.internal
curl -s --max-time 2 -H "X-aws-ec2-metadata-token-ttl-seconds: 60" \
     -X PUT http://169.254.169.254/latest/api/token >/dev/null && echo "EC2" || echo "non EC2"
```

Anche il prompt lo tradisce: su Amazon Linux è `[ec2-user@ip-10-20-0-15 ~]$`, mentre un
`bash-5.2#` nudo e con i permessi di root è quasi sempre un container.

**Non è un problema.** Il progetto gira benissimo in un container: salta la sezione 5,
usa SQLite e prosegui. Dentro un container sei già root, quindi togli ogni `sudo`, e
salta anche la sezione 8 (systemd) usando il trasporto `stdio` oppure lanciando il
server in primo piano:

```bash
python -m vulnagent.mcp_server.server --transport streamable-http --host 0.0.0.0 --port 8765
```

Se invece PostgreSQL ti serve davvero in un container, non annidare Docker: installalo
nativamente con `dnf install -y postgresql15-server && postgresql-setup --initdb`,
oppure fai girare il database in un secondo container accanto al primo.

Diagnosi rapida, dalla più economica alla più costosa:

```bash
vulnagent health                 # adapter
vulnagent tools --mcp inproc     # server, senza rete di mezzo
pytest -q                        # logica
vulnagent scenarios              # catena completa, senza modello
vulnagent ask "..." --trace      # con il modello
```

---

## 12. Spegnere e riaccendere

```bash
aws ec2 stop-instances  --instance-ids i-xxxxxxxxxxxx
aws ec2 start-instances --instance-ids i-xxxxxxxxxxxx
```

Al riavvio Docker e il servizio MCP ripartono da soli; la base dati è su volume
persistente. Quando hai finito del tutto:

```bash
aws ec2 terminate-instances --instance-ids i-xxxxxxxxxxxx
```

---

## 13. Passi successivi

1. **Tenable reale** — il periodo di prova dura 60 giorni: attivalo vicino alla
   consegna, non prima. Istruzioni nella sezione 4 di [`runbook-demo.md`](runbook-demo.md).
2. **Shirudo reale** — seconda istanza, procedura in
   [`runbook-demo.md`](runbook-demo.md). Attenzione: il progetto è in pre-release, si
   compila dai sorgenti e la procedura documentata richiede `/dev/kvm`, quindi
   un'istanza `.metal`.
3. **Irrobustire** — l'elenco dei limiti noti è in [`architecture.md`](architecture.md);
   il primo da affrontare è lo spostamento del gate di conferma al confine del server.
