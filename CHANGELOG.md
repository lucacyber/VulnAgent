# Changelog

Ogni versione corrisponde a un pacchetto consegnato. Il formato segue
[Keep a Changelog](https://keepachangelog.com/it/1.1.0/) e la numerazione
[SemVer](https://semver.org/lang/it/).

Per sapere quale versione hai installato:

```bash
python -c "import importlib.metadata as m; print(m.version('vulnagent-mcp'))"
```

---

## [1.4.0] - 2026-12-31

### Corretto

- **Diagnosi del 413 riscritta: era sbagliata.** La v1.3.0 attribuiva l'errore alla
  dimensione in byte della conversazione. Non e' cosi'. Su un servizio a consumo
  misurato un 413 significa che la *singola* richiesta supera l'intera allocazione di
  token al minuto, mentre un 429 segnala traffico eccessivo nel tempo: il primo non si
  risolve aspettando, il secondo si'. Il messaggio ora lo dice e riporta le parole del
  fornitore, che nominano il limite e la dimensione richiesta. Misurato: i risultati
  degli strumenti pesano 6-7 KB, troppo poco perche' la spiegazione precedente reggesse.
- **`max_tokens` non veniva inviato.** Su un piano gratuito l'allocazione per la
  risposta viene riservata contro il budget al minuto, quindi lasciarla implicita puo'
  rendere ogni richiesta troppo grande da sola. Ora e' esplicito, configurabile con
  `LLM_MAX_TOKENS`, con valore predefinito 2048.

### Aggiunto

- Due limiti dichiarati nell'elaborato: l'integrazione Tenable non e' mai stata
  collegata al prodotto reale (prodotto commerciale, nessuna utenza disponibile), e il
  tetto di token al minuto di un piano gratuito e' strutturalmente incompatibile con un
  ciclo agentico, che a ogni iterazione ritrasmette cronologia e definizioni degli
  strumenti.
- `docs/test-output/02-groq.txt`: esito della campagna con il modello reale, 6/15.

---

## [1.3.0] - 2026-12-31

### Aggiunto

- **Attesa e ritentativo sui limiti di frequenza.** Un piano gratuito risponde HTTP 429
  per qualche secondo alla volta; il provider ora onora l'intestazione `Retry-After` e,
  quando manca, attende con backoff esponenziale (2 s, 4 s, 8 s..., massimo 30 s) fino a
  cinque volte. Prima il 429 era marcato ritentabile ma il ciclo riprovava subito e una
  volta sola, bruciando il budget di ritentativi senza mai riuscire: l'attesa appartiene
  al trasporto, non al ciclo dell'agente.
- **`vulnagent scenarios --delay N`**: pausa fra uno scenario e il successivo. Quindici
  scenari consecutivi saturano il limite di un piano gratuito; `--delay 5` distribuisce
  la campagna su circa due minuti e il provider quasi non deve attendere.
- `docs/test-output/`: l'output letterale di ogni esecuzione, un file per comando, per
  poter risalire da ogni cifra dell'elaborato all'esecuzione che l'ha prodotta.

### Corretto

- **HTTP 413 diagnosticato invece che riportato.** Una conversazione che supera il tetto
  di payload del fornitore produceva un generico "returned HTTP 413". Ora il messaggio
  nomina la causa (la conversazione accumulata) e dice cosa fare, ed e' marcato NON
  ritentabile: il turno successivo sarebbe solo piu' grande.
- Riga S01 della tabella degli scenari nell'elaborato: 8.183 -> **8.248**. La prosa
  citava gia' 97.577 mentre la tabella sommava 97.512.

---

## [1.2.1] - 2026-12-31

### Modificato

- Quattro passaggi dell'elaborato riscritti nel registro indicato dall'autore: la
  conseguenza di sicurezza della scelta architetturale e' resa esplicita invece di
  restare implicita (esecuzione locale e riservatezza dei nomi host, fixture e assenza
  di credenziali di produzione in test, gate come controllo tecnico e non procedurale,
  asset ambiguo come rischio di incidente). Corretto "tre provider" in **quattro**:
  il factory ne costruisce ollama, openai_compatible, anthropic e scripted.
- Documento a 9.937 parole (da 9.883), limite 10.000.

---

## [1.2.0] - 2026-12-29

### Aggiunto

- `scripts/evidence.py`: estrae da un log JSONL un blocco largo 78 colonne, pronto da
  incollare in appendice. Mostra la domanda, ogni chiamata con i suoi argomenti,
  l'esito del gate di conferma, la risposta finale e la contabilita'. Esclude i prompt
  integrali e i payload grezzi, che da soli seppellirebbero cio' che l'estratto deve
  mostrare. Un rifiuto dell'operatore viene etichettato "rifiuto dell'operatore, non un
  errore", perche' `is_error` e' falso mentre `error_type` e' valorizzato e la riga
  "esito ok [user_denied]" si leggeva male.
- `docs/evidence-runbook.md`: i dieci comandi da eseguire per raccogliere gli estratti
  richiesti dalla traccia, quattro nominali e sei anomali, ciascuno con cio' che deve
  succedere e cio' che va cercato nel risultato.

---

## [1.1.0] - 2026-12-29

### Corretto

- **`risk_prioritize` lasciava un vuoto che il modello riempiva da solo.** Il campo
  `rationale` aggiungeva la frase "no vendor patch is available yet" solo quando la
  patch NON c'era, e taceva quando c'era. Un modello reale (gpt-oss-120b via Groq) ha
  letto quel silenzio come risposta negativa e ha attribuito "nessuna patch disponibile"
  anche a CVE-2026-90002, che la patch ce l'ha. Quattro righe su cinque corrette, una
  inventata per analogia con le vicine. `PrioritisedFinding` ora espone
  `patch_available` e `shield_available` come booleani sempre presenti: l'assenza di
  una informazione non e' piu' esprimibile come silenzio.
- **I consumi non dicevano quale modello li avesse prodotti.** `docs/test-results.json`
  era una lista nuda di scenari: nessuna traccia di provider, modello o versione
  dell'SDK, cioe' esattamente le tre variabili che spostano i numeri. Ora il file ha
  una busta con `provider`, `model`, `mcp_sdk_version`, `engine_version`,
  `generated_at` e `price_per_mtok`. Quando `--provider` e' omesso il runner usa lo
  script deterministico, non il provider dell'ambiente, e la busta lo dichiara come
  `scripted` invece di attribuire i numeri a un modello che non ha girato.

### Modificato

- Totale della campagna da 97.512 a **97.577 token** (+0,07%): i due campi nuovi
  allargano lo schema di output. Aggiornati README, CHANGELOG, elaborato e la soglia
  del controllo di deriva in CI, che e' stato adeguato alla nuova struttura del file.

---

## [1.0.5] - 2026-12-29

### Aggiunto

- `docs/queries.sql`: dodici query annotate per ispezionare il database senza passare
  dall'agente, fra cui il punteggio scomposto nelle tre componenti e una query che
  quantifica il punteggio che il gate sottrae a ciascun finding. Tutte verificate
  contro lo schema reale.
- `docs/dataset.md` documenta due trappole dello schema che falsano le query scritte
  a intuito: `finding.state` e' `OPEN` maiuscolo perche' SQLAlchemy salva il nome del
  membro dell'enum, e `risk_assessment` conserva lo storico, quindi un JOIN diretto
  duplica i finding rivalutati.

---

## [1.0.4] - 2026-12-29

### Corretto

- **La stima dei costi restava a zero con un provider a pagamento.** Un commento nel
  codice prometteva le variabili `LLM_PRICE_PROMPT` e `LLM_PRICE_COMPLETION`, ma nessuno
  le leggeva: `vulnagent ask` usava sempre il listino interno, che per Groq, OpenRouter e
  Together era zero. Risultato, `est. $0.000000` su esecuzioni realmente fatturate. Le
  due variabili sono ora implementate in `Settings`, applicate da `build_provider` a
  qualunque fornitore e documentate in `.env.example`. Lo zero nel listino interno
  significa «sconosciuto», non «gratuito», e il commento adesso lo dice.

---

## [1.0.3] - 2026-12-29

### Aggiunto

- **`vulnagent models`**: elenca i modelli che le credenziali configurate raggiungono
  davvero, segnalando se `LLM_MODEL` non è fra questi. L'identificativo del modello è
  l'unico pezzo di configurazione che marcisce da solo: i fornitori li ritirano senza
  preavviso e l'HTTP 404 che ne deriva è indistinguibile da una chiave rifiutata finché
  non si legge il corpo della risposta. Implementato per i provider compatibili con il
  dialetto OpenAI (`GET /models`) e per Ollama (`GET /api/tags`).

### Corretto

- **Nome di modello obsoleto nella documentazione.** README e guida di installazione
  indicavano `llama-3.3-70b-versatile` come esempio per Groq; quel modello è passato
  all'offerta Enterprise e una chiave ordinaria riceve un 404. Gli esempi usano ora
  `openai/gpt-oss-120b`, con l'avvertenza di verificare comunque con `vulnagent models`
  invece di fidarsi di un nome scritto in un documento.

---

## [1.0.2] - 2026-12-29

### Corretto

- **`vulnagent logs` e `--trace` mangiavano i nomi dei tool.** Rich legge le parentesi
  quadre come marcatori di stile, quindi `calls=[cmdb_get_asset]` veniva stampato come
  `calls=`. Il dettaglio di ogni riga è ora passato per `rich.markup.escape`, mantenendo
  il colore sul nome dell'evento. Difetto visibile proprio nell'output che si allega
  all'elaborato come evidenza.

### Aggiunto

- **`scripts/mock_llm_server.py`**, finto endpoint OpenAI-compatibile per collaudare il
  percorso «modello reale» senza chiave API. Il provider deterministico collauda il
  ciclo ma scavalca lo strato HTTP: un errore nella serializzazione dei messaggi o nel
  formato delle tool call non emergerebbe. La sequenza programmata invoca di proposito
  un tool con un parametro non valido e poi si corregge leggendo l'errore strutturato.

---

## [1.0.1] - 2026-12-29

### Aggiunto

- **`scripts/cloudshell-setup.sh`**, bootstrap idempotente per AWS CloudShell. CloudShell
  conserva solo la cartella utente fra un riavvio di sessione e l'altro: tutto ciò che
  `dnf` installa finisce fuori da lì e sparisce, quindi Python 3.11 va reinstallato ogni
  volta e l'ambiente virtuale, che pure persiste, resta con un collegamento simbolico
  rotto verso un interprete che non c'è più. Lo script rileva la situazione, rifà
  l'ambiente quando serve, installa il progetto, genera le fixture e popola la base dati.
  Su una sessione già pronta non fa nulla e termina in pochi millisecondi. Avverte anche
  se il progetto si trova fuori dalla cartella utente, cioè dove verrebbe perso.
- Sezione dedicata a CloudShell nel README, con il limite di spazio della cartella utente
  e l'elenco di ciò che su CloudShell non è disponibile.

---

## [1.0.0] - 2026-12-29

Prima versione consegnata. Tutto quanto segue è già incluso: l'elenco serve a
documentare cosa è stato corretto durante la messa a punto, perché diverse di queste
correzioni sono materiale per la discussione dell'elaborato.

### Funzionalità

- **Sistema informativo**: 11 tabelle (CMDB, registro vulnerabilità, osservabilità
  dell'agente), 18 asset sintetici su 6 servizi di business, 15 CVE fittizie, 36
  finding, 5 shield firmati.
- **Server MCP** su protocollo 2026-07-28: 9 tool, 4 con effetti di scrittura, 3
  soggetti a conferma umana. Trasporti `stdio`, `streamable-http` e in memoria.
- **Motore di rischio deterministico 2.0**: `SCORE = minaccia + esposizione + business`
  su scala 3-30, con minaccia da tabelle a bande VPR v2 ed EPSS, pavimento KEV a 9,0, e
  business derivato da RPO, RTO e MTD del servizio.
- **Harness agentico** scritto da zero: 7 condizioni di arresto, validazione JSON Schema
  lato client, gate human-in-the-loop guidato dalle annotation del protocollo, logging
  JSONL con contabilizzazione dei token, 4 provider LLM dietro un'unica interfaccia.
- **Collaudo**: 64 test unitari e 15 scenari funzionali (7 nominali, 8 anomali) con 59
  asserzioni, eseguibili senza chiave API.
- **CI GitHub Actions**: lint, test, scenari su Python 3.11 e 3.13, più due controlli di
  contratto (nove tool con esattamente tre sotto conferma; `docs/tools.md` rigenerato).

### Corretto durante la messa a punto

- **Motore di rischio, somma pura troppo permissiva.** Una DoS di bassa gravità su un
  host internet di un servizio vitale raggiungeva la stessa fascia di una RCE in KEV,
  perché i termini di contesto valgono due terzi del punteggio e sono identici per tutte
  le vulnerabilità dello stesso host. Introdotto il gate di minaccia
  (`0,40 + 0,60 x minaccia/10`), disattivabile con una costante.
- **Errori dei tool invisibili al modello.** Un'eccezione generica tornava al client come
  `Error executing tool X` senza messaggio, e il modello ritentava identico. La gerarchia
  di errori eredita ora dalla `ToolError` dell'SDK, che il protocollo tratta come
  fallimento previsto: il testo con causa e suggerimento raggiunge il modello e rende
  possibile l'autocorrezione.
- **Rilevatore di cicli troppo aggressivo.** Confrontava solo il nome del tool e
  interrompeva esecuzioni legittime; ora confronta la firma completa, nome più argomenti.
- **Il seed cancellava lo storico dell'agente.** Gli scenari che ripopolano la base dati
  azzeravano anche `agent_run` e `agent_step`, rendendo impossibile aggregare i costi.
  Separate le tabelle di business da quelle di osservabilità.
- **`docs/tools.md` derivava a ogni rigenerazione**, perché incorporava un timestamp preso
  dall'orologio al momento del seed. L'istante dello scan sintetico è ora una costante
  fissa condivisa da seed e generatore di fixture.
- **Rollback degli shield non modellato.** Shirudo rimuove uno shield solo con una
  seconda direttiva firmata costruita contro l'impronta del payload: il catalogo conserva
  ora `unload_ref` e `payload_sha256`, e l'adapter dichiara l'impossibilità invece di
  scoprirla al momento del rollback.
- **`pyproject.toml` dichiarava `setuptools>=68`** usando però la forma SPDX della licenza
  (PEP 639), accettata solo da 77.0.0: verificato, con la 75 la build fallisce con
  `required: ['text']`. L'isolamento della build lo nascondeva scaricando una setuptools
  più recente, quindi il difetto emergeva solo con `--no-build-isolation`.
- **Documentazione di installazione**: `python3 -m venv` prelevava la 3.9 su Amazon Linux
  2023, RHEL 9 e Debian 11; ora l'interprete 3.11 è chiamato per nome con controllo di
  versione immediato. Il passo Docker è dichiarato opzionale e il caso «dentro un
  container, systemd non è PID 1» è documentato.
- **Rimosso l'extra `web`** dal `pyproject.toml`: dichiarava dipendenze per
  un'interfaccia web che non esiste.

### Note sulla riproducibilità

I consumi citati nell'elaborato (97.577 token, 0,0151 $) valgono per le versioni fissate
in `requirements.lock.txt`. Il conteggio dei token non dipende solo da questo codice ma
anche da quanto sono estesi gli schemi JSON che `tools/list` pubblica, generati dall'SDK
MCP e da Pydantic: il passaggio da mcp 2.3.0 a 2.4.1 li ha resi più compatti e ha
abbassato l'intera campagna del 9 per cento senza che una riga del progetto cambiasse. Un
job della CI fallisce se la misura si sposta di oltre il 2 per cento.

### Da verificare sul campo

Due percorsi del codice girano finora solo contro adapter offline, perché la messa a
punto è avvenuta senza credenziali: `TenableVMProvider` contro l'API reale e
`ShirudoAdapter` contro un host reale. Shirudo è inoltre in pre-release e i parametri
della sua riga di comando cambieranno.
