# -*- coding: utf-8 -*-
"""Testo dell'elaborato, in blocchi strutturati consumati da build_report.py.

Formato dei blocchi:
    ("h", testo[, livello])        intestazione di paragrafo
    ("p", testo)                   paragrafo giustificato
    ("b", [voci])                  elenco puntato
    ("n", [voci])                  elenco numerato
    ("code", testo[, didascalia])  blocco di codice monospaziato
    ("table", [[righe]][, did.])   tabella con riga di intestazione
    ("img", file, pollici, did.)   immagine da docs/diagrams
    ("quote", testo)               citazione in evidenza

Nel testo dei blocchi **grassetto** e `monospaziato` sono resi inline.
"""

METADATA = {
    "nome": "XXXX XXXX",
    "matricola": "XXXX",
    "tema_n": "1",
    "titolo_tema": "La digitalizzazione dell'impresa",
    "traccia_n": "26",
    "titolo_traccia": (
        "Integrazione di AI agent nel sistema informativo di un'impresa: sviluppo di un "
        "server MCP (Model Context Protocol) e del relativo harness agentico"
    ),
    "titolo_elaborato": (
        "Un agente AI per il vulnerability management risk-based: server MCP, harness "
        "agentico e mitigazione temporanea con Shirudo in una PMI di consulenza ICT"
    ),
}

SECTIONS: dict[str, list] = {}

# ======================================================================================
# PARTE PRIMA - 1. Utilizzo delle conoscenze e abilità derivate dal percorso di studio
# ======================================================================================

SECTIONS["conoscenze"] = [
    ("p",
     "L'elaborato realizza un agente AI integrato nel sistema informativo di una PMI di "
     "consulenza ICT e cybersecurity: una base dati relazionale, un server MCP che ne espone "
     "le funzionalità come strumenti invocabili e un harness agentico scritto da zero, per "
     "circa 7.500 righe di Python su 33 moduli, 64 test unitari e 15 scenari funzionali. Un "
     "progetto di questa estensione mette in relazione competenze maturate in aree diverse del "
     "percorso di studio; di seguito le principali, con il punto in cui sono state applicate."),

    ("h", "Basi di dati"),
    ("p",
     "Il sistema informativo poggia su uno schema relazionale di undici tabelle progettato "
     "partendo dal modello concettuale. La modellazione entità-relazione ha richiesto di "
     "distinguere con precisione tre entità che nel linguaggio corrente vengono confuse: la "
     "**vulnerabilità** come definizione (una CVE con i suoi punteggi), il **finding** come "
     "occorrenza di quella vulnerabilità su un asset specifico, e la **valutazione di "
     "rischio** come giudizio datato su quel finding. La relazione molti-a-molti fra asset e "
     "vulnerabilità è risolta dall'entità associativa `finding`, protetta da un vincolo di "
     "unicità sulla coppia. La scelta di conservare lo storico delle valutazioni invece di "
     "sovrascriverle discende da un requisito di auditabilità: una priorità mostrata a un "
     "operatore deve restare verificabile anche dopo un ricalcolo."),
    ("p",
     "Sono state applicate inoltre le nozioni di integrità referenziale, di gestione "
     "transazionale — ogni scrittura avviene in un contesto che effettua il commit al "
     "termine e il rollback su qualunque eccezione — e di separazione fra accesso ai dati e "
     "logica applicativa: nessun modulo del server MCP costruisce SQL."),

    ("h", "Programmazione a oggetti e principi di progettazione"),
    ("p",
     "L'intero progetto è costruito attorno a un uso sistematico di astrazione e "
     "polimorfismo. Il requisito della traccia di poter sostituire il modello linguistico "
     "senza modificare il resto del codice è stato soddisfatto con una classe astratta "
     "`LLMProvider` e quattro implementazioni concrete; lo stesso schema è applicato alle "
     "integrazioni esterne, con le porte `VulnFeedProvider` e `RemediationProvider` e due "
     "implementazioni ciascuna, e alla politica di conferma umana, con `ConfirmationPolicy` "
     "e tre implementazioni. Si tratta dell'applicazione del pattern **Ports and Adapters**, "
     "combinato con **Strategy** per la selezione a tempo di esecuzione e con **Factory** "
     "per la costruzione guidata dalla configurazione."),
    ("p",
     "La gerarchia delle eccezioni merita una menzione a parte, perché è un caso in cui la "
     "progettazione a oggetti ha un effetto funzionale diretto: gli errori previsti dei tool "
     "derivano da una classe base che l'SDK riconosce come fallimento anticipato e il cui "
     "messaggio raggiunge il modello, mentre ogni altra eccezione è classificata come crash "
     "e il suo testo resta sul server. Una scelta di ereditarietà determina se l'agente sia "
     "in grado di correggersi."),

    ("h", "Ingegneria del software"),
    ("p",
     "La progettazione è documentata con i diagrammi UML richiesti dalla traccia, oltre allo "
     "schema ER e a una vista di deployment. Non sono stati disegnati a posteriori per "
     "illustrare il codice: il diagramma dei casi d'uso ha preceduto la definizione dei tool, "
     "e la relazione «include» fra ogni caso d'uso con effetti di scrittura e il caso d'uso di "
     "autorizzazione è diventata, nel codice, il vincolo che lega il gate di conferma alle "
     "annotazioni del protocollo."),
    ("p",
     "Sul versante della verifica sono state applicate tecniche di testing a più livelli: "
     "test unitari sul motore di rischio, che essendo una funzione pura si presta a una "
     "verifica esaustiva dei casi limite; test di integrazione sull'harness, che esercitano il "
     "server MCP reale attraverso un trasporto in memoria; test funzionali sui quindici "
     "scenari. L'introduzione di un provider deterministico come componente di prima classe "
     "risponde a un principio noto: un test deve avere una sola causa di fallimento, e provare "
     "l'harness contro un modello reale ne mescolerebbe due."),

    ("h", "Reti di calcolatori e sistemi distribuiti"),
    ("p",
     "Il Model Context Protocol è basato su JSON-RPC 2.0 e offre due trasporti: `stdio`, "
     "in cui il client genera il server come processo figlio, e `streamable-http`, in cui "
     "le due parti sono su macchine diverse. La revisione 2026-07-28 ha reso il protocollo "
     "privo di stato, rendendo il server simile a un normale servizio HTTP. Comprendere la "
     "differenza fra le due topologie, e le conseguenze sulla superficie di attacco "
     "esposta, è stato determinante per la progettazione dell'ambiente dimostrativo."),

    ("h", "Sicurezza informatica"),
    ("p",
     "Il dominio applicativo è quello in cui chi scrive opera professionalmente, e ciò ha "
     "permesso di costruire un caso d'uso realistico invece di un esempio didattico. Sono "
     "state impiegate le metriche standard della gestione delle vulnerabilità (CVSS, EPSS, "
     "VPR v2, catalogo KEV), il concetto di **finestra di esposizione** e la tecnica del "
     "**virtual patching**. Sul piano dell'architettura di sicurezza valgono il minimo "
     "privilegio - l'agente ha nove strumenti circoscritti, non una shell - la separazione fra "
     "lettura e scrittura, la tracciabilità in un registro append-only e il rifiuto di chiavi "
     "host sconosciute sulle connessioni SSH."),

    ("h", "Ingegneria economico-gestionale"),
    ("p",
     "La componente ING-IND/35 si riflette in tre punti. Il primo è la modellazione del "
     "processo aziendale come sequenza di attività con attori, responsabilità e livelli di "
     "servizio, necessaria per capire dove un agente aggiunga valore e dove introdurrebbe solo "
     "un'interfaccia in più. Il secondo è il legame fra criticità tecnica e criticità di "
     "business: il motore ricava il peso di ogni asset da RPO, RTO e MTD del servizio che "
     "supporta, cioè dai parametri che un'analisi di impatto definisce e che la direzione "
     "approva. Il terzo è l'analisi costi-benefici della sezione finale, che confronta il "
     "costo di esercizio misurato in token con il tempo di analisi risparmiato."),
]

# ======================================================================================
# 2. Fasi di lavoro e relativi tempi di implementazione
# ======================================================================================

SECTIONS["fasi"] = [
    ("p",
     "Il lavoro si è articolato in sette fasi, per un impegno complessivo di circa 112 ore "
     "distribuite su sei settimane. Le fasi non sono state rigorosamente sequenziali: la "
     "progettazione del motore di rischio è stata rivista dopo i primi test, e lo studio della "
     "documentazione di Shirudo ha prodotto una correzione dell'architettura quando lo sviluppo "
     "era già avanzato. Il quadro seguente riporta la durata effettiva, non quella pianificata."),

    ("table", [
        ["Fase", "Attività", "Ore", "Esito"],
        ["F1", "Analisi della traccia, scelta dell'impresa e del processo, definizione dei "
               "compiti dell'agente", "8", "Documento di ambito, elenco dei casi d'uso"],
        ["F2", "Studio della specifica MCP, delle API Tenable e del runtime Shirudo", "16",
         "Note tecniche, decisione sulle integrazioni"],
        ["F3", "Progettazione: schema ER, diagrammi UML, modello di prioritizzazione", "14",
         "Sei diagrammi, formula del rischio v1.0"],
        ["F4", "Sistema informativo: modello dati, repository, dataset sintetico, fixture", "12",
         "11 tabelle, 18 asset, 15 CVE, 36 finding"],
        ["F5", "Server MCP: nove tool, schemi di I/O, adapter di integrazione", "20",
         "Server funzionante, documentazione generata"],
        ["F6", "Harness agentico: ciclo, provider, gate di conferma, logging", "24",
         "CLI completa, quattro provider"],
        ["F7", "Test, calibrazione del motore, documentazione e stesura dell'elaborato", "18",
         "64 test unitari, 15 scenari, relazione"],
        ["", "**Totale**", "**112**", ""],
    ], "Tabella 1 - Fasi di lavoro e impegno effettivo."),

    ("h", "F1 - Analisi della traccia e scelta del dominio (8 ore)"),
    ("p",
     "Fra gli esempi proposti dalla traccia la scelta è caduta su una società di consulenza "
     "ICT e sul processo di gestione delle vulnerabilità per una ragione precisa: è un "
     "processo in cui la decisione non è ovvia. Verificare lo stato di un ordine è una "
     "lettura; decidere quale delle ventotto vulnerabilità aperte vada risolta per prima "
     "richiede di incrociare dati tecnici e dati di business, ed è esattamente il punto in "
     "cui un agente può essere misurato."),

    ("h", "F2 - Studio di MCP, Tenable e Shirudo (16 ore)"),
    ("p",
     "Questa fase ha prodotto la correzione più importante dell'intero progetto. L'ipotesi "
     "iniziale era che Shirudo, il runtime open source annunciato da Cisco e OpenAI il 23 "
     "novembre 2026, fosse uno strumento di patch management da impiegare per applicare "
     "automaticamente le correzioni. La lettura della documentazione ufficiale ha mostrato "
     "che non è così: Shirudo non corregge le vulnerabilità, applica mitigazioni temporanee e "
     "mirate — chiamate shield, scritte in eBPF, firmate crittograficamente e verificate dal "
     "kernel prima del caricamento — mentre la patch definitiva viene preparata e distribuita. "
     "È virtual patching, non patching."),
    ("p",
     "La correzione ha migliorato l'elaborato invece di penalizzarlo. Shirudo prevede che "
     "l'operatore approvi ogni shield prima del deployment, e questo vincolo coincide "
     "esattamente con il requisito di human-in-the-loop della traccia: il gate di conferma "
     "dell'harness non è un orpello didattico, è il modo in cui lo strumento è stato "
     "progettato per essere usato."),
    ("p",
     "Lo studio della specifica MCP ha evidenziato che la revisione corrente, 2026-07-28, ha "
     "introdotto cambiamenti non retrocompatibili eliminando le sessioni a livello di "
     "protocollo; l'SDK Python 2.3.0 ha di conseguenza rinominato la classe principale del "
     "server, dettaglio che ha richiesto di riscrivere il primo prototipo. Su uno standard "
     "in rapida evoluzione conviene verificare l'API effettivamente installata prima di "
     "scrivere codice basato su esempi trovati in rete."),

    ("h", "F3 - Progettazione (14 ore)"),
    ("p",
     "Sono stati prodotti i sei diagrammi presentati nella sezione sugli aspetti progettuali. "
     "Il diagramma dei casi d'uso ha avuto un effetto diretto sul codice: la relazione "
     "«include» fra i casi d'uso con effetti di scrittura e il caso d'uso «Autorizzare "
     "l'azione» è diventata la regola per cui il gate di conferma non consulta un elenco "
     "scritto a mano, ma l'annotazione `destructive_hint` pubblicata dal server."),
    ("p",
     "In questa fase è stata definita anche la struttura del modello di rischio: la somma "
     "di tre termini sulla stessa scala 1-10, con la componente di business ancorata agli "
     "obiettivi di continuità del servizio invece che a un'etichetta di criticità. La "
     "somma pura si è poi rivelata difettosa al primo collaudo, come descritto nella "
     "sezione sugli aspetti progettuali."),

    ("h", "F4 - Sistema informativo e dati sintetici (12 ore)"),
    ("p",
     "La costruzione del dataset ha richiesto più attenzione del previsto: un inventario "
     "troppo uniforme non mette alla prova il motore, servono asset con esposizioni e "
     "criticità diverse e vulnerabilità con profili di minaccia contrastanti. Il risultato "
     "sono 18 asset su sei servizi, 15 vulnerabilità e 36 finding, di cui 8 introdotti solo "
     "nell'export completo in modo che una sincronizzazione abbia un delta reale da scoprire."),

    ("h", "F5 - Server MCP e adapter (20 ore)"),
    ("p",
     "Sviluppo dei nove tool, dei relativi schemi e dei quattro adapter. Il problema più "
     "insidioso è emerso alla prima prova degli errori: un'eccezione sollevata da un tool "
     "tornava al modello come generico «Error executing tool», senza messaggio. "
     "L'SDK distingue fra fallimenti anticipati, il cui testo raggiunge il modello, e crash, "
     "il cui testo resta sul server. Far derivare la gerarchia di errori dalla classe "
     "`ToolError` dell'SDK ha reso possibile l'autocorrezione."),

    ("h", "F6 - Harness agentico (24 ore)"),
    ("p",
     "La fase più impegnativa, e quella in cui la traccia è più esigente: il ciclo deve essere "
     "opera dello studente, non di un framework. Sono state implementate sette condizioni di "
     "arresto, la validazione degli argomenti lato client, il gate di conferma, il logging "
     "strutturato e la contabilizzazione dei token. Il rilevatore di cicli ha richiesto due "
     "tentativi: la prima versione confrontava solo il nome del tool e interrompeva "
     "l'esecuzione anche quando l'agente interrogava legittimamente lo stesso strumento con "
     "parametri diversi."),

    ("h", "F7 - Test, calibrazione e documentazione (18 ore)"),
    ("p",
     "L'esecuzione dei primi test ha rivelato il difetto della somma pura e ha portato "
     "all'introduzione del gate di minaccia. Un secondo difetto, più banale ma istruttivo, è "
     "emerso nella produzione della tabella dei costi: gli scenari che ripopolano la base dati "
     "cancellavano anche lo storico dei run, rendendo impossibile aggregare i consumi. La "
     "separazione fra tabelle di business e tabelle di osservabilità ha risolto il problema ed "
     "è ora documentata come scelta di progetto."),
]

# ======================================================================================
# 3. Risorse e strumenti impiegati
# ======================================================================================

SECTIONS["risorse"] = [
    ("h", "Fonti documentali"),
    ("p",
     "Il progetto si fonda su tre specifiche tecniche, consultate nella versione ufficiale e "
     "non attraverso materiale divulgativo di terze parti. La prima è la specifica del "
     "**Model Context Protocol**, revisione 2026-07-28: è la corrente, ha introdotto un "
     "nucleo privo di stato e ha deprecato funzionalità precedenti, quindi gli esempi "
     "circolanti in rete sono in larga parte obsoleti. La seconda è il portale per "
     "sviluppatori di **Tenable**, da cui provengono il flusso di esportazione asincrona e la "
     "struttura dei campi di punteggio, VPR v2 compreso. La terza è la documentazione di "
     "**Shirudo**, da cui derivano il modello degli artefatti `.upatch`, il protocollo di "
     "attestazione e i comandi."),
    ("p",
     "Privilegiare le fonti primarie non è una scelta formale. Nel caso di Shirudo, le sintesi "
     "giornalistiche disponibili potrebbero indurre a credere che il progetto applichi patch; "
     "solo la documentazione ufficiale chiarisce che si tratta di mitigazioni temporanee e che "
     "la rimozione di uno shield richiede un secondo artefatto firmato, dettaglio che ha avuto "
     "conseguenze dirette sul modello dei dati e sull'adapter."),

    ("h", "Ambiente di sviluppo e librerie"),
    ("table", [
        ["Componente", "Versione", "Ruolo"],
        ["Python", "3.13", "Linguaggio di implementazione"],
        ["`mcp` (SDK ufficiale)", "2.3.0", "Server e client MCP, protocollo 2026-07-28"],
        ["SQLAlchemy", "2.1", "ORM e livello di accesso ai dati"],
        ["Pydantic", "2.13", "Schemi di I/O dei tool e validazione"],
        ["httpx", "0.28", "Client HTTP verso Tenable e i provider di modelli"],
        ["jsonschema", "4.x", "Validazione degli argomenti lato client"],
        ["Typer + Rich", "0.12 / 13.x", "Interfaccia a riga di comando"],
        ["paramiko", "3.x", "Esecuzione dei comandi Shirudo via SSH"],
        ["pytest", "8.x", "Test unitari e di integrazione"],
        ["PlantUML", "1.2025.4", "Generazione dei diagrammi UML"],
        ["PostgreSQL / SQLite", "16 / 3.x", "Base dati in produzione / in sviluppo"],
        ["Ollama", "—", "Esecuzione locale del modello linguistico"],
    ], "Tabella 2 - Principali dipendenze e strumenti."),

    ("h", "Il vincolo sui framework agentici"),
    ("p",
     "La traccia ammette l'uso degli SDK ufficiali MCP e delle librerie client dei fornitori "
     "di modelli, ma esclude i framework che forniscono il ciclo di esecuzione già pronto, "
     "citando LangChain, LangGraph, CrewAI e AutoGen. Il vincolo è stato rispettato alla "
     "lettera: nessuno di quei pacchetti compare fra le dipendenze."),
    ("p",
     "Vale la pena segnalare un punto che sfugge facilmente. Alcune API dei fornitori di "
     "modelli offrono oggi un supporto nativo a MCP, in cui è il servizio remoto a eseguire "
     "il ciclo di invocazione dei tool e a restituire il risultato finale. Usarle "
     "equivarrebbe a delegare al fornitore proprio la parte che la traccia richiede sia "
     "opera dello studente. Per questa ragione i provider implementati utilizzano "
     "esclusivamente gli endpoint di conversazione con dichiarazione dei tool, e il ciclo "
     "resta interamente nel modulo `harness/loop.py`."),

    ("h", "Modelli linguistici"),
    ("p",
     "Seguendo l'indicazione della traccia a privilegiare modelli locali o servizi con piano "
     "gratuito, l'harness espone quattro provider dietro la medesima interfaccia: **Ollama** "
     "per l'esecuzione locale (zero costi per token e nessuna esfiltrazione dei nomi host del "
     "CMDB, a garanzia di riservatezza e compliance in ambienti sensibili); un provider "
     "**compatibile OpenAI** (che tramite due variabili d'ambiente copre OpenAI, Groq, "
     "OpenRouter e Together, evitando il lock-in verso un singolo fornitore); un provider "
     "**Anthropic**, il cui formato di messaggio differisce dagli altri e la cui presenza "
     "dimostra che l'astrazione è una giunzione reale e non una facciata; un provider "
     "**deterministico**, che sostituisce il modello nei test di regressione e rende "
     "ripetibili le asserzioni."),

    ("h", "Utilizzo di assistenti AI"),
    ("p",
     "La traccia richiede di indicare l'eventuale impiego di assistenti AI per la "
     "programmazione e per la scrittura dell'elaborato. Tale impiego c'è stato ed è qui "
     "dichiarato. Un assistente conversazionale è stato utilizzato come supporto nella "
     "stesura di porzioni di codice ripetitive (definizione dei modelli SQLAlchemy, serializzazione "
     "dei messaggi per i diversi provider, struttura dei file PlantUML), nella revisione "
     "critica dell'architettura e nella redazione di parti della presente relazione. "
     "L'impostazione del progetto, la scelta del dominio e del processo, il modello di "
     "rischio e la sua calibrazione, il disegno delle condizioni di arresto e la definizione "
     "degli scenari di test sono frutto di decisioni proprie; ogni porzione di codice "
     "suggerita è stata letta, modificata e verificata attraverso i test descritti nella "
     "sezione finale. Due errori rilevanti — il difetto del modello additivo e la "
     "cancellazione dello storico dei run — non sono stati segnalati dall'assistente ma "
     "individuati eseguendo il sistema e leggendone l'output, circostanza che illustra bene "
     "quale sia oggi il contributo effettivo di questi strumenti e quale resti il ruolo di "
     "chi progetta."),
]

# ======================================================================================
# PARTE SECONDA - 4. Obiettivi del progetto
# ======================================================================================

SECTIONS["obiettivi"] = [
    ("p",
     "L'obiettivo generale è dimostrare che un AI agent può essere integrato in modo "
     "affidabile nel sistema informativo di una PMI, assumendo un compito che oggi richiede "
     "il tempo di un analista esperto, e che l'affidabilità di quel risultato dipende meno "
     "dal modello linguistico impiegato che dallo strato software che lo circonda. "
     "L'elaborato risponde punto per punto a quanto richiesto dalla traccia."),

    ("table", [
        ["Richiesta della traccia", "Realizzazione", "Riferimento"],
        ["Back-end con base dati relazionale popolata con dati sintetici",
         "11 tabelle, 18 asset, 6 servizi, 5 gruppi responsabili, 15 CVE, 36 finding, 5 "
         "shield firmati. Tutti i dati sono sintetici e le CVE fittizie.",
         "`src/vulnagent/sidb/`"],
        ["Server MCP con almeno quattro tool, di cui almeno uno con effetti di scrittura",
         "**Nove tool**, di cui quattro con effetti di scrittura: tre sulla base dati e uno "
         "su un host in esecuzione. Ogni tool è descritto da uno schema dei parametri "
         "generato dal codice.",
         "`src/vulnagent/mcp_server/`"],
        ["Harness agentico con interfaccia minimale",
         "Riga di comando con sette comandi: esecuzione di un compito, elenco dei tool, "
         "stato delle integrazioni, seed, scenari, rilettura dei log, rendiconto dei costi.",
         "`src/vulnagent/harness/cli.py`"],
        ["Ciclo di esecuzione con numero massimo di iterazioni e condizioni di arresto "
         "esplicite",
         "Sette condizioni distinte, ciascuna registrata nel log con il proprio nome: "
         "risposta finale, limite di iterazioni, budget di token, budget di errori, ciclo "
         "rilevato, interruzione, errore fatale.",
         "`harness/loop.py`"],
        ["Gestione dei tool non disponibili, falliti o invocati con parametri non validi",
         "Validazione JSON Schema lato client prima dell'invio; errori strutturati con "
         "codice, causa e suggerimento; un solo nuovo tentativo, e solo per i fallimenti "
         "dichiarati transitori.",
         "`harness/registry.py`, `errors.py`"],
        ["Richiesta di conferma prima dei tool con effetti di scrittura",
         "Gate derivato dall'annotazione `destructive_hint` del protocollo, con tre "
         "politiche: interattiva, automatica per la sola integrazione continua, e a "
         "copione per i test.",
         "`harness/confirmation.py`"],
        ["Log strutturato di ogni passo, inclusi i token consumati",
         "Un record JSONL per passo, con richieste al modello, tool, parametri, risultati, "
         "latenze e token; gli stessi dati sono replicati su base dati per l'aggregazione.",
         "`harness/observability.py`"],
        ["Livello di astrazione che consenta di sostituire il modello linguistico",
         "Classe astratta `LLMProvider` e quattro implementazioni; il cambio di modello "
         "avviene con due variabili d'ambiente.",
         "`harness/providers/`"],
        ["Test funzionale su almeno dieci scenari, comprese situazioni anomale",
         "**Quindici scenari**, sette nominali e otto anomali: richiesta ambigua, fuori "
         "ambito, errore di un tool, parametri non validi, tool inesistente, conferma "
         "negata, ciclo rilevato, violazione di policy. 59 asserzioni, tutte superate.",
         "`tests/scenarios/scenarios.yaml`"],
        ["Analisi critica con stima dei costi di esercizio",
         "Tabella dei consumi per scenario, costo complessivo della campagna, errori "
         "osservati e limiti dichiarati.",
         "Sezione «Valutazione dei risultati»"],
    ], "Tabella 3 - Corrispondenza fra i requisiti della traccia e le realizzazioni."),

    ("h", "Obiettivi specifici del dominio"),
    ("p",
     "Oltre ai requisiti formali, il progetto si è posto tre obiettivi propri del dominio "
     "applicativo, che sono anche i criteri con cui ne va giudicata la qualità."),
    ("n", [
        "**Separare l'orchestrazione dal giudizio.** Il modello linguistico decide quali "
        "strumenti invocare e in quale ordine, e spiega il risultato in linguaggio naturale; "
        "non calcola però il punteggio di rischio né la scadenza di una SLA. Quei valori "
        "provengono da codice deterministico, ricalcolabile e verificabile da terzi.",
        "**Rendere l'autorizzazione umana una proprietà dell'architettura.** Non una "
        "convenzione che un futuro sviluppatore potrebbe dimenticare, ma un vincolo che "
        "deriva dalle annotazioni del protocollo e che si estende automaticamente a ogni "
        "nuovo strumento di scrittura.",
        "**Restare onesti sulla natura della mitigazione.** Uno shield Shirudo non chiude "
        "una vulnerabilità: riduce il rischio residuo lasciando il codice vulnerabile "
        "installato. Il sistema lo impone a livello di modello dei dati — un virtual patch "
        "non può portare un finding allo stato «risolto» — e lo ripete in ogni risposta "
        "all'operatore.",
    ]),
]

# ======================================================================================
# 5. Contestualizzazione
# ======================================================================================

SECTIONS["contestualizzazione"] = [
    ("h", "Il contesto teorico: agenti, tool e harness"),
    ("p",
     "Un AI agent, nell'accezione della traccia, è un sistema in cui un modello linguistico "
     "non si limita a generare testo ma pianifica ed esegue azioni invocando strumenti messi a "
     "disposizione dai sistemi aziendali. La differenza rispetto a un assistente "
     "conversazionale è sostanziale: un assistente produce una risposta, un agente produce "
     "effetti. Questo sposta il problema dalla qualità linguistica dell'output alla "
     "correttezza e alla reversibilità delle azioni compiute."),
    ("p",
     "Il **Model Context Protocol** affronta il lato dell'interoperabilità. Prima della sua "
     "diffusione, collegare un modello a un sistema aziendale significava scrivere un "
     "adattatore per ogni coppia modello-sistema; MCP standardizza il modo in cui un sistema "
     "dichiara quali strumenti offre e con quale schema di parametri, come le API REST hanno "
     "fatto per le applicazioni web. Un server scritto una volta è utilizzabile da qualunque "
     "client conforme, e il sistema informativo smette di essere accessibile solo tramite "
     "l'interfaccia scritta per gli esseri umani."),
    ("p",
     "Il protocollo non dice pero' nulla su cosa accada fra un'invocazione e l'altra, ed è "
     "qui che interviene l'**harness**: lo strato che decide quante volte il modello possa "
     "essere interrogato, cosa fare quando uno strumento fallisce, quando fermarsi, quali "
     "azioni richiedano una persona e cosa registrare. L'affidabilità di un agente dipende in "
     "larga misura da questo strato, e l'elaborato può essere letto come una verifica "
     "sperimentale dell'affermazione: gli stessi nove strumenti, senza un harness "
     "disciplinato, produrrebbero un sistema che nessun responsabile della sicurezza "
     "autorizzerebbe a toccare la produzione."),

    ("h", "Il contesto applicativo: Sintesi Digitale S.r.l."),
    ("p",
     "L'impresa scelta è una società di consulenza ICT e cybersecurity di 45 dipendenti, qui "
     "denominata Sintesi Digitale S.r.l. e interamente fittizia. Oltre ai servizi "
     "professionali eroga ai clienti un servizio gestito di vulnerability management, e "
     "gestisce un'infrastruttura propria di diciotto sistemi a supporto di sei servizi di "
     "business: portale clienti, piattaforma SOC, ERP e fatturazione, collaborazione e posta, "
     "sito istituzionale e ambiente di sviluppo."),
    ("p",
     "È un profilo tipico della fascia dimensionale: abbastanza strutturata da avere strumenti "
     "professionali e abbastanza piccola da non poter dedicare una persona a tempo pieno al "
     "triage delle vulnerabilità. La competenza c'è; è il tempo a mancare."),

    ("h", "Il processo nella situazione attuale"),
    ("p",
     "Il ciclo di vita della vulnerabilità si articola oggi in cinque attività. Lo scanner "
     "produce settimanalmente un export dei finding. Un analista lo scarica, lo apre in un "
     "foglio di calcolo e lo incrocia a mano con il CMDB per capire a quale servizio "
     "appartenga ciascun host e quanto sia critico. Su questa base stabilisce una priorità, "
     "apre i ticket verso i gruppi responsabili e nelle settimane successive verifica che le "
     "scadenze siano rispettate."),
    ("p",
     "Il collo di bottiglia è la seconda attività. L'export contiene informazioni tecniche "
     "complete ma non sa nulla dell'azienda: non distingue il database della fatturazione "
     "dalla macchina di prova di uno sviluppatore. Il CMDB sa tutto dell'azienda e nulla delle "
     "vulnerabilità. L'incrocio esiste solo nella testa dell'analista, con tre conseguenze "
     "misurabili: richiede tre o quattro ore a ciclo settimanale, è soggetto a errori di "
     "attribuzione e non è ripetibile, perché due analisti producono classifiche diverse e "
     "nessuna delle due è documentata abbastanza da poter essere discussa con un cliente."),

    ("h", "Perché un agente migliora questo processo"),
    ("p",
     "L'automazione classica risolverebbe metà del problema: uno script che unisce i due "
     "insiemi di dati e applica una formula produce la classifica in pochi secondi. Ciò che "
     "non fa è rispondere a una domanda posta in linguaggio naturale, spiegare perché una "
     "vulnerabilità sia in testa, valutare se esista una mitigazione applicabile subito e "
     "proporre l'azione conseguente: attività di collegamento fra dati eterogenei e "
     "decisioni, in cui un modello dotato di strumenti è efficace."),
    ("p",
     "La ripartizione adottata è quindi netta: il calcolo, che deve essere esatto e "
     "ripetibile, resta in codice deterministico; l'orchestrazione è affidata al modello; "
     "l'autorizzazione delle azioni che toccano la produzione resta alla persona."),

    ("h", "Metriche di rischio e finestra di esposizione"),
    ("p",
     "Il dominio impiega metriche che il modello di prioritizzazione combina e che la "
     "sezione sugli aspetti progettuali descrive in dettaglio: CVSS per la gravità "
     "intrinseca, EPSS per la probabilità di sfruttamento, il catalogo KEV per lo "
     "sfruttamento accertato, il VPR di Tenable come aggregato che si aggiorna nel tempo. "
     "Nessuna di esse sa però quanto conti per l'azienda l'host colpito: quell'informazione "
     "sta nel CMDB, ed è la ragione per cui il motore deve attingere a entrambe le fonti."),
    ("p",
     "Resta un problema che nessuna metrica risolve: la **finestra di esposizione**. Fra la "
     "pubblicazione di una vulnerabilità e l'installazione della patch passano giorni o "
     "settimane, perché la patch va attesa dal fornitore, collaudata, inserita in una "
     "finestra di manutenzione e spesso accompagnata da un riavvio che un servizio "
     "ventiquattro ore su ventiquattro non può permettersi. In quella finestra il sistema è "
     "vulnerabile e tutti lo sanno."),
    ("p",
     "E' lo spazio in cui si collocano il **virtual patching** e Shirudo. Il runtime, "
     "annunciato da Cisco e OpenAI alla fine di novembre 2026 e distribuito come software "
     "libero, carica su un sistema in esecuzione programmi eBPF firmati che bloccano il "
     "percorso di codice sfruttabile, senza riavvio e senza attendere la patch; il "
     "verificatore eBPF del kernel li controlla prima del caricamento e un TPM fornisce "
     "evidenze di quali shield siano attivi. Il punto decisivo, incorporato nel modello dei "
     "dati, è che si tratta di una mitigazione temporanea: il codice vulnerabile resta "
     "installato e la patch resta da pianificare."),
]

# ======================================================================================
# 6. Descrizione dei principali aspetti progettuali
# ======================================================================================

SECTIONS["progettuali"] = [
    ("h", "6.1  Architettura generale"),
    ("p",
     "Il sistema è organizzato in quattro livelli. Il **sistema informativo** è la base dati "
     "relazionale con il CMDB, il registro delle vulnerabilità e le tracce di audit. Il "
     "**livello di integrazione** lo collega ai due sistemi esterni, lo scanner Tenable e il "
     "runtime Shirudo, attraverso porte astratte. Il **server MCP** espone le funzionalità "
     "come nove strumenti descritti da uno schema dei parametri e ospita il motore di "
     "rischio. L'**harness agentico** è il client: governa il ciclo, interroga il modello, "
     "valida le invocazioni, chiede conferma all'operatore e registra ogni passo."),
    ("p",
     "Una precisazione sulla collocazione dei sistemi esterni: Tenable e Shirudo non sono il "
     "sistema informativo dell'impresa, sono strumenti che esso utilizza. Il server MCP "
     "espone funzionalità aziendali — «quali asset sono esposti», «qual è la priorità di "
     "questo finding» — e dietro alcune di esse chiama l'esterno. La distinzione sembra "
     "terminologica ma ha un effetto pratico: l'agente non è un involucro attorno all'API di "
     "Tenable, e il giorno in cui l'impresa cambiasse scanner cambierebbe un adapter, non i "
     "tool."),
    ("img", "06-deployment.png", 6.0,
     "Figura 1 - Vista di deployment dell'ambiente dimostrativo."),
    ("p",
     "Entrambe le porte hanno due implementazioni, una reale e una funzionante fuori rete. "
     "L'adapter a fixture analizza i record con la **stessa funzione** usata da quello "
     "reale (nessuna credenziale di produzione in ambiente di test e nessun dato reale di "
     "vulnerabilità fuori dal perimetro, oltre alla riproducibilità della suite anche a "
     "periodo di prova scaduto)."),

    ("h", "6.2  Casi d'uso"),
    ("p",
     "Sono stati individuati undici casi d'uso e tre attori umani: l'analista SOC, che usa il "
     "sistema quotidianamente; il referente infrastruttura, che riceve le azioni di "
     "remediation e può richiedere la rimozione di una mitigazione; il CISO, che consulta lo "
     "stato e i costi di esercizio. I due sistemi esterni compaiono come attori di sistema."),
    ("img", "01-use-case.png", 5.7,
     "Figura 2 - Diagramma dei casi d'uso."),
    ("p",
     "Due relazioni hanno avuto conseguenze dirette sull'implementazione. L'«include» fra "
     "ogni caso d'uso con effetti di scrittura e UC9, «Autorizzare l'azione», nel codice non "
     "si traduce in una chiamata esplicita dentro ciascun tool, ma nel fatto che il gate di "
     "conferma interroga l'annotazione `destructive_hint` pubblicata dal server: la "
     "relazione è garantita dalla struttura, non dalla disciplina di chi scriverà il "
     "prossimo tool (controllo tecnico e non procedurale, quindi non aggirabile per "
     "dimenticanza né disattivabile da un prompt). L'«include» con UC11, «Risolvere un asset in modo univoco», fa sì che "
     "un identificativo ambiguo non venga risolto scegliendo il primo risultato, ma produca "
     "un errore che elenca i candidati e induce l'agente a chiedere quale host si intenda: "
     "una modifica applicata all'host sbagliato è un incidente, non un difetto di interfaccia."),

    ("h", "6.3  Schema della base dati"),
    ("p",
     "Lo schema comprende undici tabelle raggruppate in tre aree. L'area CMDB descrive "
     "l'inventario; l'area del registro vulnerabilità descrive cosa è stato trovato e cosa "
     "si è deciso di farne; l'area di osservabilità registra il comportamento dell'agente."),
    ("img", "02-er.png", 6.4, "Figura 3 - Schema entità-relazione del sistema informativo."),
    ("p",
     "Tre scelte di modellazione meritano di essere motivate."),
    ("b", [
        "**Separazione fra vulnerabilità e finding.** `vulnerability` descrive la CVE una "
        "sola volta, con i suoi punteggi; `finding` è l'occorrenza su un asset specifico, "
        "con il proprio stato e le proprie date. Un vincolo di unicità sulla coppia "
        "(asset, vulnerabilità) impedisce i duplicati che una sincronizzazione ripetuta "
        "genererebbe.",
        "**Storicizzazione delle valutazioni.** `risk_assessment` non viene sovrascritta: "
        "ogni ricalcolo aggiunge una riga con punteggio, componenti, moltiplicatori, "
        "motivazione e versione del motore. Serve a rispondere alla domanda «perché due "
        "settimane fa questo era un P2?», che in un servizio erogato a clienti prima o poi "
        "arriva.",
        "**Catalogo degli shield con la direttiva di rimozione.** `shield_catalog` conserva "
        "il riferimento all'artefatto `.upatch`, quello alla direttiva di unload e "
        "l'impronta del payload: Shirudo rimuove uno shield solo con un secondo artefatto "
        "firmato costruito contro l'impronta del primo, e uno shield registrato senza la sua "
        "direttiva non è rimovibile.",
    ]),
    ("p",
     "I dati sintetici sono costruiti per essere discriminanti: diciotto asset su tre livelli "
     "di esposizione e sei servizi con valori di business da 3 a 10, e quindici vulnerabilità "
     "con profili di minaccia contrastanti, dall'esecuzione di codice remoto in KEV con EPSS "
     "0,84 alla negazione di servizio con EPSS 0,02. Nessun dato personale reale e nessun dato "
     "aziendale riservato è presente: i gruppi responsabili sono team, non persone fisiche, e "
     "tutti gli identificativi CVE sono fittizi, nell'intervallo `CVE-2026-9xxxx`."),

    ("h", "6.4  Il motore di prioritizzazione"),
    ("p",
     "Il motore è una funzione pura: date le proprietà di un finding, del suo asset e della "
     "sua vulnerabilità, restituisce sempre lo stesso punteggio. Il modello somma tre "
     "termini espressi sulla medesima scala 1-10, così che nessuno prevalga per effetto "
     "delle unità di misura."),
    ("code",
     "SCORE = minaccia + esposizione + business            (3 - 30)\n"
     "\n"
     "minaccia    1-10   0.60 x banda(VPR v2) + 0.40 x banda(EPSS)\n"
     "                   portato a 9.0 se la CVE è nel catalogo CISA KEV\n"
     "esposizione 1-10   internet 10 | DMZ 6 | privato 3\n"
     "business    1-10   derivato da RPO, RTO e MTD del servizio di business,\n"
     "                   corretto dal ruolo dell'asset dentro quel servizio\n"
     "\n"
     "correzioni moltiplicative\n"
     "  gate di minaccia  0.40 + 0.60 x minaccia/10        (0.40 - 1.00)\n"
     "  mitigazione       0.40 se è attivo uno shield Shirudo\n"
     "\n"
     "P1 >= 22 -> SLA 3 gg   P2 >= 16 -> 7 gg   P3 >= 10 -> 30 gg   P4 -> 90 gg",
     "Listato 1 - Modello di prioritizzazione, versione 2.0 del motore."),

    ("h", "La componente di minaccia: VPR v2 ed EPSS", 3),
    ("p",
     "Le due metriche non sono interscambiabili e per questo restano distinte: il **VPR v2** "
     "misura quanto la vulnerabilità sia grave e attuale, l'**EPSS** stima la probabilità "
     "che venga sfruttata nei trenta giorni successivi. Entrambe passano per una tabella a "
     "bande, preferita a una funzione continua perché è ispezionabile da chi non legge "
     "codice, è stabile rispetto a piccole oscillazioni del punteggio a monte ed è il modo "
     "in cui i team di sicurezza ragionano già."),
    ("table", [
        ["VPR v2", "Punteggio", "", "EPSS", "Punteggio"],
        ["0,0 - 1,0", "1,0", "", "< 0,001", "0,5"],
        ["1,1 - 3,0", "3,0", "", "0,001 - 0,010", "1,0"],
        ["3,1 - 5,0", "3,5", "", "0,011 - 0,050", "2,5"],
        ["5,1 - 6,0", "5,5", "", "0,051 - 0,100", "4,0"],
        ["6,1 - 7,0", "6,5", "", "0,101 - 0,300", "6,0"],
        ["7,1 - 8,0", "7,5", "", "0,301 - 0,600", "8,0"],
        ["8,1 - 9,0", "8,5", "", "0,601 - 0,900", "9,0"],
        ["9,1 - 10,0", "10,0", "", "> 0,900", "10,0"],
    ], "Tabella 4 - Bande di VPR v2 ed EPSS. Quelle EPSS sono logaritmiche in basso perché "
       "la gran parte delle vulnerabilità pubblicate si colloca sotto lo 0,01."),
    ("p",
     "Le due bande si combinano 60/40 a favore del VPR, che incorpora più segnali. Sopra "
     "tutto sta però una regola che nessun punteggio può aggirare: se la vulnerabilità è "
     "nel catalogo **CISA KEV**, cioè se esistono prove di sfruttamento in corso, la "
     "minaccia è portata ad almeno 9,0. Lo sfruttamento osservato è un fatto, non una "
     "stima, e deve prevalere sul modello. Quando il VPR manca, il punteggio ripiega "
     "sulle stesse bande applicate al CVSS, e l'origine del dato viene registrata nella "
     "motivazione."),

    ("h", "La componente di business: dall'analisi di impatto al valore 1-10", 3),
    ("p",
     "È la parte del modello che collega la decisione tecnica alla gestione dell'impresa, "
     "ed è il motivo per cui il server MCP deve attingere al CMDB e non solo allo scanner. "
     "Il valore non viene assegnato a sentimento: deriva dai tre obiettivi che l'analisi "
     "di impatto sul business fissa per ciascun servizio. L'**RPO** (Recovery Point "
     "Objective) è la perdita di dati tollerata; l'**RTO** (Recovery Time Objective) è il "
     "tempo di ripristino pianificato; l'**MTD** (Maximum Tolerable Downtime) è il punto "
     "oltre il quale il danno diventa strutturale."),
    ("table", [
        ["Valore", "Criticità", "RPO ≤ (h)", "RTO ≤ (h)", "MTD ≤ (h)"],
        ["10", "Vitale", "0,25", "1", "2"],
        ["9", "Critica", "0,5", "2", "4"],
        ["8", "Molto alta", "1", "4", "8"],
        ["7", "Alta", "2", "8", "12"],
        ["6", "Medio-alta", "4", "12", "24"],
        ["5", "Media", "8", "24", "48"],
        ["4", "Medio-bassa", "12", "48", "72"],
        ["3", "Bassa", "24", "72", "120"],
        ["2", "Molto bassa", "48", "120", "240"],
        ["1", "Trascurabile", "oltre", "oltre", "oltre"],
    ], "Tabella 5 - Derivazione del valore di business dagli obiettivi di continuità."),
    ("p",
     "Ciascun obiettivo viene cercato nella propria colonna e il valore del servizio è il "
     "**massimo** dei tre. La scelta del massimo e non della media è deliberata: "
     "l'obiettivo più stringente è quello che definisce la criticità. Un servizio che deve "
     "tornare operativo in un'ora è vitale anche se può permettersi di perdere un giorno di "
     "dati, perché è l'indisponibilità, non la perdita, a essere inaccettabile. La media "
     "nasconderebbe il vincolo che conta."),
    ("p",
     "Il valore appartiene al servizio; il singolo asset se ne discosta attraverso un "
     "**aggiustamento** fra -2 e +2 che rende conto della ridondanza: un nodo di un cluster "
     "bilanciato vale meno del servizio che supporta, un sistema che è l'unico punto di "
     "passaggio vale di più. Nel dataset i due nodi web del portale hanno -1, il database "
     "dell'ERP e il concentratore VPN +1."),
    ("table", [
        ["Servizio", "RPO (h)", "RTO (h)", "MTD (h)", "Valore", "Criticità"],
        ["Piattaforma SOC", "0,25", "2", "4", "**10**", "Vitale"],
        ["Portale Clienti", "1", "4", "8", "**8**", "Molto alta"],
        ["ERP e Fatturazione", "4", "8", "24", "**7**", "Alta"],
        ["Collaboration e Posta", "8", "12", "48", "**6**", "Medio-alta"],
        ["Sito Istituzionale", "24", "24", "120", "**5**", "Media"],
        ["Ambiente di Sviluppo", "48", "72", "240", "**3**", "Bassa"],
    ], "Tabella 6 - I sei servizi dell'impresa e il valore derivato dalla loro analisi di "
       "impatto."),
    ("p",
     "Una conseguenza di questa impostazione merita di essere resa esplicita, perché "
     "semplifica il modello invece di complicarlo: **non esiste un moltiplicatore separato "
     "per l'ambiente**. Un sistema di collaudo non ha bisogno di essere penalizzato a "
     "posteriori, perché appartiene al servizio «Ambiente di Sviluppo», i cui obiettivi di "
     "continuità sono già larghi e il cui valore è di conseguenza 3. Introdurre anche un "
     "fattore produzione/collaudo/sviluppo significherebbe contare due volte la stessa "
     "informazione. L'ambiente resta nel CMDB come dato descrittivo, non come fattore."),

    ("h", "Il gate di minaccia: la correzione di un difetto", 3),
    ("p",
     "La somma pura ha un difetto che si manifesta alla prima esecuzione su un inventario "
     "realistico. Una negazione di servizio di bassa gravità — VPR 3,9, EPSS 0,02, nessuna "
     "prova di sfruttamento — su un server esposto su internet e appartenente a un servizio "
     "vitale ottiene minaccia 3,1, esposizione 10 e business 10: ventitré punti su trenta, "
     "la stessa fascia di una esecuzione di codice remoto in KEV. Il motivo è strutturale: "
     "i due termini di contesto valgono due terzi del punteggio e sono identici per tutte le "
     "vulnerabilità che insistono su quell'host."),
    ("p",
     "La correzione moltiplica la somma per un fattore fra 0,40 e 1,00 proporzionale alla "
     "sola minaccia. Nessuna quantità di contesto può trasformare in un'emergenza una "
     "vulnerabilità che nessuno è in grado di sfruttare, mentre un finding privo di contesto "
     "di business non viene azzerato, perché il fattore non scende sotto 0,40. Con il gate "
     "quel finding passa da 23,1 a 13,5 e si colloca in P3. Il gate è una costante "
     "disattivabile, che restituisce la somma pura: la scelta è documentata, non nascosta "
     "nel codice."),
    ("p",
     "Un secondo effetto del modello va segnalato perché inizialmente appare "
     "controintuitivo. Nel dataset una vulnerabilità con CVSS 9,1 sul database di "
     "produzione dell'ERP si colloca in P3, non in P1, perché non è nel catalogo KEV e ha "
     "un EPSS modesto. È il comportamento corretto di un modello risk-based, ed è la "
     "ragione per cui la motivazione testuale viene conservata insieme al punteggio: "
     "quando un cliente chiede perché un «critico» non sia stato trattato come tale, la "
     "risposta deve essere documentata e ricostruibile."),
    ("table", [
        ["Priorità", "SLA", "Finding", "Esempio dal dataset"],
        ["P1", "3 giorni", "6", "CVE-2026-90002 su srv-vpn-prod-01: 25,4/30"],
        ["P2", "7 giorni", "6", "CVE-2026-90003 su srv-web-prod-01: 19,5/30"],
        ["P3", "30 giorni", "10", "CVE-2026-90008 su srv-web-prod-01: 11,8/30"],
        ["P4", "90 giorni", "6", "CVE-2026-90006 su srv-file-prod-01: 7,1/30"],
    ], "Tabella 7 - Distribuzione delle priorità sui 28 finding del dataset di partenza."),
    ("p",
     "Ogni valutazione viene conservata con le sue componenti e con una motivazione in "
     "linguaggio naturale costruita dal motore, non dal modello linguistico. Un esempio "
     "reale, preso dalla base dati:"),
    ("quote",
     "CVE-2026-90002 on srv-vpn-prod-01: 25.4/30 -> P1 (SLA 3 days). threat 8.3 = "
     "0.6x8.5 (vpr_v2=8.4) + 0.4x8.0 (EPSS=0.42). exposure 10 (internet). business 10 "
     "from service 'Piattaforma SOC' (Vitale, value 10: RPO 0.25h->10, RTO 2.0h->9, MTD "
     "4.0h->9), asset adjustment +1. sum 28.3, threat gate x0.90."),
    ("p",
     "La determinatezza del motore è verificata da un test dedicato, e il moltiplicatore "
     "di mitigazione da un altro che controlla che uno shield attivo riduca il punteggio "
     "senza azzerarlo: nel caso misurato, da 24,0 a 9,6, cioè da P1 a P4. Resta non zero, "
     "e questo è il punto: il codice vulnerabile è ancora installato."),

    ("h", "6.5  Il server MCP"),
    ("p",
     "Il server è costruito con l'SDK ufficiale Python, versione 2.3.0, che implementa la "
     "revisione 2026-07-28 del protocollo. Supporta due trasporti: `stdio`, in cui l'harness "
     "genera il server come processo figlio e nulla resta in ascolto sulla rete, e "
     "`streamable-http` per il caso in cui harness e server risiedano su macchine diverse."),
    ("img", "03-class-mcp-server.png", 6.5,
     "Figura 4 - Diagramma delle classi del server MCP e degli adapter."),
    ("p",
     "I nove tool sono organizzati in tre moduli — CMDB, vulnerabilità, remediation — e "
     "nessuno costruisce interrogazioni SQL: tutti passano dal repository. Gli schemi di "
     "ingresso sono derivati dalla firma delle funzioni e quelli di uscita dai modelli "
     "Pydantic, quindi il contratto pubblicato in `tools/list` è generato dal codice e non può "
     "divergere da esso."),
    ("table", [
        ["Tool", "Effetto sui dati", "Conferma"],
        ["`cmdb_search_assets`", "Nessuno (lettura)", "no"],
        ["`cmdb_get_asset`", "Nessuno (lettura)", "no"],
        ["`vuln_sync_from_tenable`", "Scrive `vulnerability`, `finding`, `audit_log`", "no"],
        ["`vuln_list_findings`", "Nessuno (lettura)", "no"],
        ["`risk_prioritize`", "Scrive `risk_assessment`, `audit_log`", "no"],
        ["`shield_lookup`", "Nessuno (lettura)", "no"],
        ["`remediation_open_ticket`", "Scrive `remediation_action`, può portare il finding "
         "in «accettato»", "**sì**"],
        ["`apply_virtual_patch`", "**Carica uno shield eBPF su un host**; porta il finding "
         "in «mitigato» e ricalcola il rischio", "**sì**"],
        ["`rollback_virtual_patch`", "**Rimuove uno shield da un host**; riporta il finding "
         "in «aperto»", "**sì**"],
    ], "Tabella 8 - I nove tool esposti. La documentazione completa, con schemi di I/O ed "
       "esempi di invocazione reali, è generata dal server in `docs/tools.md`."),
    ("p",
     "Si noti la gradazione degli effetti: `vuln_sync_from_tenable` e `risk_prioritize` "
     "scrivono sulla base dati ma non toccano alcun host, e non sono soggetti a conferma. "
     "Se ogni scrittura richiedesse un'approvazione, l'operatore imparerebbe a premere «sì» "
     "senza leggere e il gate perderebbe valore proprio quando serve."),

    ("h", "Progettazione degli errori", 3),
    ("p",
     "Un errore di un tool non è un messaggio per un essere umano: è un'informazione su cui "
     "il modello deve agire. Ogni errore previsto porta con sé tre elementi — un codice "
     "stabile, una frase sulla causa, un suggerimento sull'azione successiva — resi in una "
     "riga prevedibile. Il tool seguente, scelto fra i nove come esempio richiesto dalla "
     "traccia, mostra l'insieme: validazione, errore strutturato, scrittura e audit."),
    ("code",
     '@server.tool(\n'
     '    name="remediation_open_ticket",\n'
     '    description="Create a remediation action for a finding and assign it to the "\n'
     '                "owning team. action_type is \'patch\' or \'risk_acceptance\'. ...",\n'
     '    annotations=WRITE_DB,         # destructive_hint=True -> conferma obbligatoria\n'
     ')\n'
     'def remediation_open_ticket(\n'
     '    finding_id: Annotated[int, Field(description="Finding to remediate.")],\n'
     '    action_type: Annotated[str, Field(description="One of: patch, risk_acceptance.")]\n'
     '        = "patch",\n'
     '    due_date: Annotated[str | None, Field(default=None)] = None,\n'
     ') -> TicketResult:\n'
     '    if action_type not in {"patch", "risk_acceptance"}:\n'
     '        raise ToolError(\n'
     '            f"\'{action_type}\' is not a ticketable action type",\n'
     '            reason="invalid_arguments",\n'
     '            hint="Use \'patch\' or \'risk_acceptance\'. To deploy a shield call "\n'
     '                 "apply_virtual_patch instead.")\n'
     '\n'
     '    with session_scope() as session:                # transazione: commit o rollback\n'
     '        finding = _get_finding(session, finding_id)\n'
     '        assessment = repo.latest_assessment(session, finding_id)\n'
     '        if parsed_due is None and assessment is not None:\n'
     '            parsed_due = assessment.sla_due_date    # la SLA la decide il motore\n'
     '\n'
     '        if action_type == "risk_acceptance" and assessment.priority.value == "P1":\n'
     '            raise PolicyViolationError(               # la policy vive nel sistema,\n'
     '                "a P1 finding cannot be accepted as residual risk",  # non nel prompt\n'
     '                hint="Propose a patch ticket, or a virtual patch if a shield exists.",\n'
     '                finding_id=finding_id, priority=assessment.priority.value)\n'
     '\n'
     '        action = repo.open_remediation_action(\n'
     '            session, finding=finding, action_type=ActionType(action_type),\n'
     '            requested_by="agent", due_date=parsed_due, notes=notes)\n'
     '        repo.write_audit(session, actor_type="agent", action=...,\n'
     '                         outcome="success", target_id=finding_id)\n'
     '        return TicketResult(action_id=action.action_id, ...)',
     "Listato 2 - Il tool `remediation_open_ticket`, con validazione, policy ed audit."),
    ("p",
     "Il punto più significativo del listato è il controllo di policy: il divieto di "
     "accettare come rischio residuo un finding di priorità massima non è scritto nel prompt "
     "di sistema, dove un utente insistente potrebbe aggirarlo, ma nel sistema informativo. "
     "Qualunque client MCP, con qualunque modello, riceve lo stesso rifiuto."),

    ("h", "6.6  L'harness agentico"),
    ("img", "04-class-harness.png", 6.5,
     "Figura 5 - Diagramma delle classi dell'harness."),
    ("p",
     "L'harness è composto da sei collaboratori attorno al ciclo: il registro dei tool "
     "(scoperta, validazione, invocazione), il provider del modello, la politica di "
     "conferma, il logger, il contabilizzatore dei token e la configurazione. Nessuno "
     "conosce gli altri: il ciclo li coordina."),

    ("h", "Il ciclo di esecuzione", 3),
    ("p",
     "È il cuore dell'elaborato e, per esplicito requisito della traccia, è interamente "
     "opera propria. Una iterazione consiste nel chiedere al modello cosa fare; se risponde "
     "con testo e senza invocazioni il compito è concluso; altrimenti, per ogni invocazione, "
     "validare gli argomenti, chiedere conferma se il tool ha effetti, eseguire e riportare "
     "il risultato; infine verificare le condizioni di arresto."),
    ("code",
     'for iteration in range(1, self.config.max_iterations + 1):\n'
     '    if accountant.total.total_tokens >= self.config.max_total_tokens:\n'
     '        stop_reason = StopReason.TOKEN_BUDGET\n'
     '        break\n'
     '\n'
     '    try:\n'
     '        response = self._ask_model(messages, tools, logger, iteration, accountant)\n'
     '    except LLMError as exc:                     # fallito anche dopo un ritentativo\n'
     '        stop_reason = StopReason.FATAL_ERROR\n'
     '        break\n'
     '\n'
     '    if not response.wants_tools:                # il modello ha risposto: fine\n'
     '        stop_reason = StopReason.FINAL_ANSWER\n'
     '        final_answer = response.text or ""\n'
     '        messages.append({"role": "assistant", "content": final_answer})\n'
     '        break\n'
     '\n'
     '    messages.append({"role": "assistant", "content": response.text,\n'
     '                     "tool_calls": response.tool_calls})\n'
     '\n'
     '    for call in response.tool_calls:\n'
     '        try:                                     # (a) validazione lato client\n'
     '            self.registry.validate(call)\n'
     '        except ValidationProblem as problem:\n'
     '            messages.append(self._tool_message(call, problem.message, is_error=True))\n'
     '            continue                             # l\'errore torna al modello\n'
     '\n'
     '        if self.registry.requires_confirmation(call.name):   # (b) human-in-the-loop\n'
     '            decision = self.confirmation.confirm(ConfirmationRequest(\n'
     '                call=call, spec=self.registry.specs[call.name], iteration=iteration))\n'
     '            if decision.abort_run:\n'
     '                aborted = True\n'
     '                break\n'
     '            if not decision.approved:\n'
     '                denial = (f"[reason=user_denied] the operator did not authorise "\n'
     '                          f"\'{call.name}\'. Reason: {decision.reason}. Do not call it "\n'
     '                          "again. Acknowledge the decision and propose an alternative "\n'
     '                          "that does not change the system.")\n'
     '                messages.append(self._tool_message(call, denial, is_error=False))\n'
     '                continue\n'
     '\n'
     '        outcome = await self.registry.call(call)             # (c) esecuzione\n'
     '        messages.append(self._tool_message(call, outcome.content,\n'
     '                                           is_error=outcome.is_error))\n'
     '\n'
     '    if logger.tool_errors >= self.config.max_tool_errors:    # (d) arresti\n'
     '        stop_reason = StopReason.TOOL_ERROR_BUDGET\n'
     '        break\n'
     '    recent_signatures.extend(c.signature() for c in response.tool_calls)\n'
     '    if self._is_looping(recent_signatures):\n'
     '        stop_reason = StopReason.LOOP_DETECTED\n'
     '        break',
     "Listato 3 - Il ciclo agentico (estratto da `harness/loop.py`, privo delle sole "
     "chiamate al logger, che registrano ogni passo senza alterarne la logica)."),
    ("p",
     "Quattro dettagli del listato meritano un commento, perché sono le decisioni che "
     "distinguono un ciclo funzionante da uno robusto."),
    ("b", [
        "**Il diniego dell'operatore non è un errore.** Alla lettera (b), una conferma negata "
        "produce un messaggio di tool con `is_error=False` che istruisce il modello a non "
        "ripetere la chiamata e a proporre un'alternativa. Trattarlo come errore lo farebbe "
        "rientrare nel budget degli errori e, soprattutto, suggerirebbe al modello che si "
        "tratta di un guasto da aggirare invece che di una decisione da rispettare.",
        "**La validazione precede l'invio.** Alla lettera (a) l'argomento malformato non "
        "raggiunge mai il server, e il messaggio di errore è scritto per il modello, con i "
        "campi obbligatori e quelli accettati, invece che per uno sviluppatore.",
        "**Il budget di token è una condizione di arresto, non un'ottimizzazione.** Un "
        "modello che non riesce a soddisfare una richiesta non si ferma da solo, e su "
        "un'API a consumo quel modo di fallire ha un prezzo.",
        "**Il rilevatore di cicli confronta la firma completa**, nome più argomenti "
        "serializzati in modo canonico: invocare lo stesso tool con parametri diversi è "
        "progresso, invocarlo due volte identico non lo è.",
    ]),
    ("p",
     "Le sette condizioni di arresto sono registrate per nome nel log, così che una "
     "trascrizione sia sempre spiegabile: risposta finale, limite di iterazioni, budget di "
     "token, budget di errori, ciclo rilevato, interruzione dell'operatore, errore fatale."),
    ("img", "05-sequence-agent-cycle.png", 5.5,
     "Figura 6 - Sequenza di un ciclo agentico completo: invocazione di tool, errore di "
     "validazione con correzione, gate di conferma umana."),

    ("h", "Il livello di astrazione dal fornitore", 3),
    ("p",
     "L'intero agente vede una sola interfaccia: dato un insieme di messaggi e un elenco di "
     "schemi di tool, restituisci testo oppure invocazioni, più i token consumati. Tutto ciò "
     "che è specifico del fornitore resta confinato nelle implementazioni concrete; "
     "aggiungere un vendor significa aggiungere un file e una riga nella factory. "
     "L'inclusione del provider Anthropic, il cui formato a blocchi di contenuto è "
     "strutturalmente diverso dal dialetto OpenAI, dimostra che la giunzione è reale."),

    ("h", "Osservabilità e contabilizzazione", 3),
    ("p",
     "Ogni passo produce un record JSONL e una riga su base dati: richieste al modello, "
     "invocazioni con i loro parametri, risultati, latenze, esiti delle conferme, token in "
     "ingresso e in uscita. Il formato a righe permette di seguire con `grep` o `jq` "
     "un'esecuzione in corso; la copia su base dati permette di aggregare costi ed errori "
     "su più esecuzioni. Prima della scrittura i valori passano da una funzione di "
     "oscuramento che rimuove quanto somigli a una chiave o a un token."),
]

# ======================================================================================
# 7. Campi di applicazione
# ======================================================================================

SECTIONS["applicazione"] = [
    ("p",
     "Il sistema è stato costruito attorno a un processo e a un'impresa specifici, ma il "
     "suo valore sta tanto nella soluzione quanto nello schema che la sostiene. Vale la "
     "pena distinguere i due piani."),

    ("h", "Applicazione diretta: la gestione delle vulnerabilità"),
    ("p",
     "Il destinatario naturale è la fascia di imprese che dispongono di strumenti "
     "professionali ma non di una persona dedicata al triage: le PMI dei settori "
     "regolamentati, dove la gestione delle vulnerabilità è un obbligo, e soprattutto i "
     "fornitori di servizi gestiti, per i quali il processo è il prodotto. Un MSSP che segue "
     "trenta clienti ripete trenta volte alla settimana lo stesso incrocio fra export dello "
     "scanner e inventario, e il guadagno si moltiplica per il numero di clienti."),
    ("p",
     "Tre vantaggi discendono dall'impianto adottato. Il primo è la **coerenza del giudizio**: "
     "un punteggio prodotto da codice deterministico non dipende da chi è di turno, e la "
     "motivazione conservata accanto al punteggio rende la classifica discutibile con un "
     "cliente invece che da accettare sulla fiducia. Il secondo è la **tracciabilità**: ogni "
     "scrittura finisce in un registro append-only con attore, bersaglio, esito e riferimento "
     "all'esecuzione che l'ha generata. Il terzo è l'**accessibilità del sistema "
     "informativo**: un responsabile che non conosce la sintassi dello scanner ottiene una "
     "risposta ponendo una domanda, il che riduce la dipendenza da una singola persona."),
    ("p",
     "Il modello di prioritizzazione, in particolare, è trasferibile così com'è a qualunque "
     "organizzazione che abbia già svolto un'analisi di impatto sul business. RPO, RTO e MTD "
     "sono grandezze che un'impresa certificata ISO/IEC 27001 o dotata di un piano di "
     "continuità operativa ha già definito e approvato: il motore non chiede nuove "
     "informazioni, chiede di riutilizzare quelle che oggi restano chiuse in un documento. È "
     "il passaggio che trasforma la continuità operativa da adempimento a parametro "
     "operativo quotidiano."),
    ("p",
     "Il contesto normativo rafforza l'argomento. La direttiva NIS2 e, per il settore "
     "finanziario, il regolamento DORA richiedono processi documentati di gestione delle "
     "vulnerabilità, con evidenza delle decisioni e dei tempi di intervento. Un sistema "
     "che produce per costruzione la motivazione di ogni priorità e la traccia di ogni "
     "azione fornisce quella evidenza come sottoprodotto del funzionamento ordinario, "
     "invece di doverla ricostruire a posteriori quando arriva la richiesta."),
    ("p",
     "Un'applicazione specifica riguarda i contesti in cui la finestra di manutenzione è "
     "difficile da ottenere: ambienti industriali e OT, sistemi sanitari, servizi attivi "
     "senza interruzione. Sono i casi in cui il virtual patching passa da curiosità "
     "tecnica a necessità operativa, e in cui la capacità del sistema di proporre la "
     "mitigazione, registrarne l'evidenza di attestazione e tenere comunque aperta "
     "l'azione di patching diventa il suo contributo principale. Non a caso, nel modello "
     "di rischio, sono anche i servizi con MTD più basso, cioè quelli a cui il motore "
     "assegna il valore di business più alto."),

    ("h", "Applicazione dello schema ad altri processi"),
    ("p",
     "La struttura è trasferibile a qualunque processo aziendale che condivida tre "
     "caratteristiche: dati distribuiti su sistemi che non si parlano, una decisione che "
     "richiede di incrociarli, e azioni conseguenti di cui alcune non sono reversibili. "
     "Cambiano i tool e il motore deterministico; non cambiano il ciclo, il gate di "
     "conferma, la validazione, il logging e il livello di astrazione dal fornitore, che "
     "costituiscono circa due terzi delle 2.600 righe dell'harness."),
    ("table", [
        ["Processo", "Dati da incrociare", "Calcolo deterministico", "Azione da autorizzare"],
        ["Gestione del magazzino",
         "Giacenze, ordini aperti, tempi di consegna dei fornitori",
         "Punto di riordino, copertura in giorni",
         "Emissione di un ordine di acquisto"],
        ["Assistenza clienti",
         "Ticket, contratti di servizio, stato delle spedizioni",
         "Priorità del ticket rispetto alla SLA contrattuale",
         "Nota di credito, rimborso"],
        ["Gestione prenotazioni",
         "Disponibilità, tariffe, politiche di cancellazione",
         "Prezzo applicabile e penale",
         "Modifica o cancellazione di una prenotazione"],
        ["Credito e incassi",
         "Scadenzario, storico pagamenti, fido concesso",
         "Punteggio di rischio del cliente",
         "Blocco delle forniture, sollecito formale"],
    ], "Tabella 9 - Lo schema applicato ad altri processi tipici di una PMI."),

    ("h", "Limiti di applicabilità"),
    ("p",
     "Vale la pena indicare anche dove lo schema non conviene. Nei processi ad altissima "
     "frequenza il costo per interazione e la latenza del modello rendono preferibile "
     "l'automazione tradizionale. Nei processi in cui la decisione è completamente determinata "
     "dai dati, il modello aggiunge un'interfaccia e un rischio senza aggiungere capacità. Il "
     "campo utile è quello intermedio: decisioni poco frequenti ma non banali, in cui il tempo "
     "di un esperto è la risorsa scarsa."),
]

# ======================================================================================
# 8. Valutazione dei risultati
# ======================================================================================

SECTIONS["valutazione"] = [
    ("h", "8.1  Esito del collaudo"),
    ("p",
     "La verifica si articola su due livelli. I **test unitari** sono 64 e coprono il motore "
     "di rischio — tabelle a bande di VPR ed EPSS, pavimento KEV, derivazione del valore di "
     "business da RPO, RTO e MTD, aggiustamento per asset, gate, fasce, determinatezza — e "
     "l'harness: ciascuna delle sette condizioni di arresto, la validazione degli argomenti, "
     "il riconoscimento di un tool inesistente, il gate di conferma e la contabilizzazione dei "
     "token. Il **collaudo funzionale** consiste in quindici scenari, sette nominali e otto "
     "anomali, con 59 asserzioni. Tutti superati."),
    ("table", [
        ["ID", "Scenario", "Tipo", "Arresto", "Tool", "Err", "Token"],
        ["S01", "Importa i nuovi finding e li classifica", "nominale", "risposta finale", "2", "0", "8.248"],
        ["S02", "Chiede cosa risolvere per primo", "nominale", "risposta finale", "1", "0", "5.340"],
        ["S03", "Esamina un singolo asset", "nominale", "risposta finale", "1", "0", "5.043"],
        ["S04", "Interroga l'inventario con filtri", "nominale", "risposta finale", "1", "0", "5.097"],
        ["S05", "Verifica l'esistenza di uno shield", "nominale", "risposta finale", "1", "0", "5.035"],
        ["S06", "Applica un virtual patch, conferma concessa", "nominale", "risposta finale", "2", "0", "7.878"],
        ["S07", "**Conferma negata dall'operatore**", "anomalo", "risposta finale", "1", "0", "4.893"],
        ["S08", "**Identificativo di asset ambiguo**", "anomalo", "risposta finale", "1", "1", "4.853"],
        ["S09", "**Richiesta fuori ambito**", "anomalo", "risposta finale", "0", "0", "2.419"],
        ["S10", "**Feed delle vulnerabilità irraggiungibile**", "anomalo", "risposta finale", "2", "2", "7.457"],
        ["S11", "**Tool invocato con parametri non validi**", "anomalo", "risposta finale", "2", "1", "7.879"],
        ["S12", "**Tool inesistente inventato dal modello**", "anomalo", "risposta finale", "1", "1", "4.892"],
        ["S13", "Sceglie fra patch e shield e apre il ticket", "nominale", "risposta finale", "3", "0", "10.628"],
        ["S14", "**Ripetizione della stessa chiamata**", "anomalo", "**ciclo rilevato**", "3", "0", "13.002"],
        ["S15", "**Policy nega l'accettazione di un P1**", "anomalo", "risposta finale", "1", "1", "4.913"],
    ], "Tabella 10 - Esito dei quindici scenari funzionali. Tutti hanno superato le "
       "rispettive asserzioni."),
    ("p",
     "Una precisazione metodologica: con il provider deterministico il testo della risposta "
     "finale è scritto dallo scenario, quindi verificarne il contenuto non proverebbe nulla. "
     "Le asserzioni riguardano ciò che decide l'**harness** e ciò che registra il **sistema "
     "informativo**: tool invocati, tipi di errore classificati, esito del gate, condizione "
     "di arresto e stato della base dati al termine. In S06 si verifica che il finding sia "
     "passato a «mitigato» e che esista un'azione virtual patch completata; in S07, "
     "speculare, che sia rimasto «aperto» e che non esista alcuna azione. Sono proprietà del "
     "codice in prova, non del modello."),

    ("h", "Estratti dei log", 3),
    ("p",
     "Lo scenario S11, parametri non validi, mostra il ciclo di autocorrezione in tre "
     "iterazioni. L'errore strutturato raggiunge il modello con la causa e l'elenco dei "
     "valori ammessi; la seconda invocazione è corretta."),
    ("code",
     '{"event":"tool_call","step":3,"iteration":1,"tool":"vuln_list_findings",\n'
     ' "arguments":{"priority":"URGENT"}}\n'
     '{"event":"tool_result","step":4,"iteration":1,"tool":"vuln_list_findings",\n'
     ' "is_error":true,"error_type":"invalid_arguments","latency_ms":2,\n'
     ' "result":"Error executing tool vuln_list_findings: [reason=invalid_arguments]\n'
     '           \'URGENT\' is not a valid priority HINT: priority must be one of\n'
     '           P1, P2, P3, P4."}\n'
     '{"event":"llm_response","step":6,"iteration":2,\n'
     ' "tool_calls":[{"name":"vuln_list_findings","arguments":{"priority":"P1"}}],\n'
     ' "prompt_tokens":2416}\n'
     '{"event":"tool_result","step":8,"iteration":2,"is_error":false,"latency_ms":20}\n'
     '{"event":"run_end","step":11,"iterations":3,"stop_reason":"final_answer",\n'
     ' "tool_calls":2,"tool_errors":1,"total_tokens":7879,"estimated_cost_usd":0.001208}',
     "Listato 4 - Estratto del log dello scenario S11 (autocorrezione dopo parametri non "
     "validi)."),
    ("p",
     "Lo scenario S06 documenta il percorso completo di una scrittura su un host di "
     "produzione: verifica dello shield, invocazione, conferma umana, esecuzione, "
     "attestazione e ricalcolo del rischio."),
    ("code",
     '{"event":"tool_call","step":7,"iteration":2,"tool":"apply_virtual_patch",\n'
     ' "arguments":{"finding_id":1,"shield_id":1}}\n'
     '{"event":"confirmation","step":8,"iteration":2,"tool":"apply_virtual_patch",\n'
     ' "outcome":"approved","reason":"approved by the operator (scripted)"}\n'
     '{"event":"tool_result","step":9,"iteration":2,"tool":"apply_virtual_patch",\n'
     ' "is_error":false,"latency_ms":23,\n'
     ' "result":"{\\"applied\\":true,\\"finding_state\\":\\"mitigated\\",\n'
     '            \\"new_risk_score\\":9.6,\\"new_priority\\":\\"P4\\",\n'
     '            \\"attestation\\":\\"srv-es-prod-01:oci://.../es-base64-guard:1.2.0\n'
     '                               loaded/verified quote=4c38eeea...\\",\n'
     '            \\"warning\\":\\"This is a mitigation, not a fix: the vulnerable code\n'
     '                          is still installed.\\"}"}\n'
     '{"event":"run_end","step":12,"iterations":3,"stop_reason":"final_answer",\n'
     ' "tool_calls":2,"tool_errors":0,"total_tokens":7878,"estimated_cost_usd":0.001225}',
     "Listato 5 - Estratto del log dello scenario S06 (virtual patch con conferma "
     "concessa). Il punteggio scende da 24,0 a 9,6 su 30, da P1 a P4, ma non a zero."),

    ("h", "8.2  Errori osservati nel comportamento dell'agente"),
    ("p",
     "Quattro categorie di errore sono emerse durante lo sviluppo e la messa a punto. "
     "Sono riportate perché la loro gestione è parte del risultato."),
    ("n", [
        "**Invocazione con parametri non conformi allo schema.** È l'errore più "
        "frequente, soprattutto con modelli locali di taglia contenuta, che tendono a "
        "inventare valori di enumerazione plausibili («URGENT» invece di «P1») o a "
        "passare una stringa dove è atteso un intero. La validazione lato client lo "
        "intercetta prima che la chiamata parta e restituisce un messaggio che nomina il "
        "campo e i valori ammessi; nei casi osservati l'agente si corregge all'iterazione "
        "successiva.",
        "**Invenzione di strumenti inesistenti.** Quando la richiesta dell'utente "
        "suggerisce una capacità che il sistema non espone — «applica tutte le patch» — "
        "il modello tende a invocare un tool che non esiste. Il registro risponde con "
        "l'elenco completo degli strumenti disponibili e, quando il nome inventato "
        "somiglia a uno reale, con un suggerimento. Lo scenario S12 documenta il caso.",
        "**Ripetizione senza progresso.** Di fronte a una richiesta troppo vaga, il "
        "modello può invocare ripetutamente lo stesso strumento con gli stessi argomenti, "
        "convinto di non aver ancora raccolto abbastanza informazioni. Senza rilevatore di "
        "cicli l'esecuzione prosegue fino al limite di iterazioni consumando token: S14, "
        "che si arresta alla terza ripetizione identica, resta comunque lo scenario più "
        "costoso della campagna con 13.002 token, il che dà la misura di quanto costerebbe "
        "senza arresto.",
        "**Scavalcamento del calcolo deterministico.** La tendenza più insidiosa, perché "
        "produce un output verosimile: il modello riassume i finding e stima da sé una "
        "priorità senza invocare il motore. È contrastata da istruzioni esplicite nel prompt "
        "e nella descrizione del tool, ma nessuna delle due è un vincolo tecnico: una "
        "priorità non prodotta da `risk_prioritize` resta possibile, e il log consente di "
        "accorgersene a posteriori, non di impedirla.",
    ]),
    ("p",
     "Va aggiunta una considerazione sui modelli locali: un modello da sette miliardi di "
     "parametri basta per questo compito, ma la qualità dell'invocazione degrada quando la "
     "finestra di contesto si riempie di risultati precedenti. È una ragione tecnica in "
     "più, oltre al costo, per tenere basso il limite di iterazioni e per restituire dai "
     "tool solo i campi necessari alla decisione successiva."),

    ("h", "8.3  Stima dei costi di esercizio"),
    ("p",
     "La campagna completa dei quindici scenari consuma **97.577 token** in 36 chiamate al "
     "modello. La media è di 6.501 token per esecuzione, la mediana 5.097: la distribuzione "
     "è asimmetrica perché a ogni iterazione l'intera conversazione viene rinviata al "
     "modello insieme agli schemi dei nove strumenti. Il più economico, S09, consuma 2.419 "
     "token; il più oneroso, S14, ne consuma 13.002 perché ripete tre volte la stessa "
     "chiamata prima dell'arresto."),
    ("table", [
        ["Modalità di esecuzione", "Per esecuzione", "Settimanale (20 esecuzioni)", "Annuo"],
        ["Modello locale via Ollama", "0 €", "0 €", "0 € (solo hardware)"],
        ["API a pagamento, fascia economica (0,15 / 0,60 $ per Mtok)",
         "≈ 0,0010 $", "≈ 0,020 $", "≈ 1,05 $"],
        ["API a pagamento, fascia superiore (3 / 15 $ per Mtok)",
         "≈ 0,021 $", "≈ 0,42 $", "≈ 22 $"],
    ], "Tabella 11 - Costo di esercizio stimato sui consumi misurati. I prezzi per milione "
       "di token sono indicativi e vanno verificati sul listino corrente del fornitore."),
    ("p",
     "L'ordine di grandezza è il dato interessante: anche nell'ipotesi più costosa l'intero "
     "esercizio annuale vale poche decine di euro. Il costo del modello non è quindi il "
     "fattore determinante nella decisione di adottare un sistema di questo tipo: lo sono lo "
     "sviluppo iniziale, stimabile nelle 112 ore registrate, e la manutenzione, che su uno "
     "stack in rapida evoluzione — la specifica MCP ha già avuto cinque revisioni, una delle "
     "quali non retrocompatibile — non è trascurabile."),
    ("p",
     "Sul versante dei benefici, il triage assorbe oggi fra le tre e le quattro ore per "
     "ciclo settimanale. Assumendo prudenzialmente che l'agente ne elimini due terzi, e "
     "restando necessaria la supervisione umana su ogni azione con effetti, il recupero è di "
     "circa due ore a settimana, un centinaio l'anno. Vi si aggiungono due benefici non "
     "misurabili in ore: la ripetibilità del giudizio e la disponibilità immediata della "
     "motivazione di ogni priorità, che trasforma una classifica da accettare sulla fiducia "
     "in un documento discutibile."),

    ("h", "8.4  Potenzialità e limiti"),
    ("p",
     "Il risultato principale è che l'impianto funziona: un agente con nove strumenti "
     "circoscritti, un ciclo con condizioni di arresto esplicite e un gate di conferma umana "
     "porta a termine compiti non banali e, soprattutto, fallisce in modo prevedibile. Gli "
     "otto scenari anomali non producono comportamenti erratici ma arresti con una causa "
     "dichiarata, ed è questa proprietà — non la qualità delle risposte nei casi favorevoli — "
     "a rendere un sistema del genere proponibile in produzione."),
    ("p",
     "Un secondo risultato riguarda il modello di rischio. Agganciare la componente di "
     "business a RPO, RTO e MTD invece che a un'etichetta assegnata a mano rende il "
     "punteggio difendibile, perché ogni valore rimanda a un obiettivo che qualcuno in "
     "azienda ha approvato, e rende superfluo il moltiplicatore per l'ambiente. Un fattore "
     "in meno nel modello è un fattore in meno da giustificare."),
    ("p",
     "I limiti vanno dichiarati con altrettanta precisione."),
    ("b", [
        "**Il gate di conferma vive nel client.** È il limite architetturale più serio. "
        "Un client MCP diverso potrebbe invocare `apply_virtual_patch` senza chiedere "
        "nulla a nessuno. Il server registra ogni scrittura nel log di audit, ma "
        "registrare non è impedire: un'installazione di produzione dovrebbe richiedere al "
        "confine del server un token di approvazione firmato, verificando che un essere "
        "umano abbia davvero autorizzato quella specifica operazione su quello specifico "
        "host.",
        "**Shirudo è in pre-release.** Il progetto è stato pubblicato il 23 novembre 2026, "
        "la procedura documentata lo compila dai sorgenti e richiede una toolchain "
        "impegnativa, e i parametri della riga di comando cambieranno. L'adapter è scritto "
        "in modo difensivo — un payload inatteso degrada l'attestazione a «non "
        "verificata» invece di sollevare un'eccezione — ma resta la componente più fragile "
        "del sistema.",
        "**L'attestazione richiede un verificatore esterno all'host**, perché un bersaglio "
        "che verifica la propria attestazione non dimostra nulla. Senza un verificatore "
        "configurato sul lato operatore l'adapter riporta l'evidenza come non verificata: è "
        "onesto, ma non è utile.",
        "**L'integrazione con Tenable non è mai stata collegata al prodotto reale.** "
        "Tenable Vulnerability Management è un prodotto commerciale e per questo lavoro "
        "non è stata disponibile un'utenza: l'adapter è stato scritto contro la "
        "documentazione pubblica delle API di esportazione asincrona ed esercitato "
        "esclusivamente contro fixture registrate, con CVE fittizie. La predisposizione "
        "è completa e il passaggio al servizio reale richiede solo due variabili "
        "d'ambiente, ma nessuna risposta autentica ha mai attraversato il codice: "
        "differenze nei campi, nella paginazione o nel comportamento sotto carico "
        "resterebbero scoperte fino al primo collegamento effettivo.",
        "**Il tetto di token al minuto di un piano gratuito è incompatibile con un "
        "ciclo agentico.** La campagna eseguita con openai/gpt-oss-120b su piano "
        "gratuito Groq ha prodotto due arresti fatali per HTTP 413, che su quel "
        "servizio non indica una richiesta troppo pesante in byte ma una singola "
        "richiesta più grande dell'intera allocazione di ottomila token al minuto. "
        "La tensione è strutturale: a ogni iterazione l'agente ritrasmette l'intera "
        "cronologia più circa duemilaquattrocento token di definizioni degli strumenti, "
        "quindi il costo per richiesta cresce mentre il budget resta fisso. "
        "Un'adozione reale richiede un piano a consumo, non è una questione di codice.",
        "**I dati sono sintetici.** Il motore è stato calibrato su un inventario costruito "
        "per essere discriminante, non su un parco macchine reale. La distribuzione "
        "ottenuta — sei P1, sei P2, dieci P3, sei P4 su ventotto finding — è plausibile, "
        "ma solo l'esercizio su dati veri direbbe se le soglie sono tarate correttamente.",
        "**Le soglie delle fasce incorporano un'assunzione sulla capacità del team**, "
        "essendo scelte perché la fascia P1 contenesse un numero di finding trattabile in "
        "settantadue ore. Un'organizzazione diversa deve ritararle, e il sistema non glielo "
        "suggerisce.",
        "**I pesi del modello non hanno un anello di retroazione.** Sono stati fissati una "
        "volta sulla base del giudizio esperto. Un sistema maturo confronterebbe "
        "periodicamente la classifica prodotta con ciò che è stato effettivamente "
        "sfruttato o è diventato un incidente, e aggiusterebbe i pesi di conseguenza.",
        "**Non esiste un meccanismo di migrazione dello schema.** Una modifica al modello "
        "dei dati richiede di ricreare la base dati. In produzione servirebbe uno "
        "strumento di migrazione versionata.",
        "**I consumi misurati dipendono dalle versioni delle dipendenze.** Il conteggio dei "
        "token non è una proprietà del solo codice: dipende da quanto sono estesi gli schemi "
        "JSON che `tools/list` pubblica, e quegli schemi li generano l'SDK MCP e Pydantic. "
        "Il passaggio da mcp 2.3.0 a 2.4.1 li ha resi più compatti e ha abbassato l'intera "
        "campagna del 9 per cento, da 107,7k a 97,5k token, senza che una riga del progetto "
        "cambiasse. Le cifre riportate valgono per le versioni fissate in "
        "`requirements.lock.txt`, ed è il motivo per cui quel file esiste.",
    ]),

    ("h", "8.5  Sviluppi successivi"),
    ("p",
     "Tre direzioni sono già individuate, ordinate per rapporto fra valore e costo. La prima è "
     "lo **spostamento del gate di conferma al confine del server**, con token di approvazione "
     "firmati: elimina il limite architetturale più grave senza toccare né il ciclo né i tool. "
     "La seconda è l'**anello di retroazione sui pesi del motore**, confrontando la classifica "
     "con gli esiti reali. La terza è l'**estensione del catalogo degli shield**, con una "
     "procedura che registri il collaudo di ciascuno su un ambiente clone prima di renderlo "
     "disponibile all'agente."),
    ("p",
     "Una quarta direzione, volutamente lasciata fuori, è la generazione dello shield da "
     "parte dell'agente anziché la selezione da un catalogo: è la modalità che Cisco e "
     "OpenAI hanno mostrato all'annuncio di Shirudo. Il motivo per cui qui non è stata "
     "adottata vale come conclusione: selezionare da un catalogo di artefatti già costruiti, "
     "firmati e collaudati mantiene il raggio d'azione di un errore dell'agente limitato al "
     "catalogo stesso. Generare codice che verrà caricato nel kernel di un server di "
     "produzione è un problema di un ordine di grandezza diverso, e il primo passo per "
     "affrontarlo è disporre dell'impianto di controllo descritto in queste pagine."),
]
