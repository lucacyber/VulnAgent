# Output letterale delle esecuzioni

Un file per comando, come e' uscito dal terminale, senza ritocchi. Serve a poter
risalire da ogni cifra citata nell'elaborato all'esecuzione che l'ha prodotta.

- `00-modelli.txt`       elenco dei modelli raggiungibili con le credenziali usate
- `01-deterministica.txt` campagna dei 15 scenari con il provider deterministico
- `02-groq.txt`           la stessa campagna con openai/gpt-oss-120b via Groq
- `03-report.txt`         rendiconto aggregato di costo e affidabilita'
- `p01.txt` … `p10.txt`   le dieci prove del runbook, con `--trace`

Gli estratti impaginati per l'appendice stanno in `docs/evidence/`, prodotti da
`scripts/evidence.py` a partire dai log JSONL in `logs/`.

## Riproduzione verificata

La campagna deterministica e' stata eseguita su due macchine diverse, con lo stesso
risultato esatto: 15/15 superati, 97.577 token. Vedi `01-deterministica.txt`, prodotto
su un'istanza EC2 Amazon Linux 2023 con Python 3.11 e ambiente virtuale ricreato da zero.
