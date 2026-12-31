-- Query di ispezione del sistema informativo di Sintesi Digitale S.r.l.
--
-- Uso interattivo:
--   sqlite3 data/vulnagent.db
--   .mode box
--   .read docs/queries.sql
--
-- Query singola dalla shell:
--   sqlite3 -box data/vulnagent.db "SELECT hostname, ip_address FROM asset;"
--
-- Se manca sqlite3:  sudo dnf install -y sqlite   (Amazon Linux 2023 / RHEL)
--                    sudo apt install -y sqlite3  (Debian / Ubuntu)

.mode box
.headers on

-- NOTA su due trappole di questo schema, scoperte testando queste query:
--
--   1. finding.state contiene 'OPEN' maiuscolo, non 'open'. SQLAlchemy salva il
--      NOME del membro dell'enum, non il suo valore. WHERE state='open' non
--      restituisce nulla, in silenzio.
--   2. risk_assessment conserva lo STORICO: un finding rivalutato ha piu' righe.
--      Un JOIN diretto duplica i finding e falsa ogni conteggio. Le query sotto
--      usano la CTE ultima_valutazione, che tiene solo l'assessment piu' recente.

-- 1. Che cosa contiene il database -------------------------------------------
SELECT 'asset' AS tabella, COUNT(*) AS righe FROM asset
UNION ALL SELECT 'business_service',   COUNT(*) FROM business_service
UNION ALL SELECT 'vulnerability',      COUNT(*) FROM vulnerability
UNION ALL SELECT 'finding',            COUNT(*) FROM finding
UNION ALL SELECT 'risk_assessment',    COUNT(*) FROM risk_assessment
UNION ALL SELECT 'shield_catalog',     COUNT(*) FROM shield_catalog
UNION ALL SELECT 'remediation_action', COUNT(*) FROM remediation_action
UNION ALL SELECT 'agent_run',          COUNT(*) FROM agent_run
UNION ALL SELECT 'audit_log',          COUNT(*) FROM audit_log;

-- 2. I servizi di business e gli obiettivi che determinano il valore 1-10 -----
--    Il valore di business non e' scelto a mano: esce da RPO, RTO e MTD.
SELECT name AS servizio, rpo_hours AS "RPO h", rto_hours AS "RTO h", mtd_hours AS "MTD h"
FROM business_service ORDER BY mtd_hours;

-- 3. Gli asset, con servizio ed esposizione -----------------------------------
SELECT a.hostname, a.ip_address AS ip, a.os_family AS os, a.exposure AS esposizione,
       s.name AS servizio, a.criticality_adjustment AS agg, a.shirudo_enabled AS shirudo
FROM asset a JOIN business_service s ON s.service_id = a.service_id
ORDER BY s.mtd_hours, a.hostname;

-- 4. LA query centrale: il punteggio scomposto nelle tre componenti ----------
--    SCORE = minaccia (VPR+EPSS) + esposizione + business, su 30.
WITH ultima_valutazione AS (
  SELECT r.* FROM risk_assessment r
  JOIN (SELECT finding_id, MAX(assessment_id) AS ultimo
        FROM risk_assessment GROUP BY finding_id) u
    ON u.ultimo = r.assessment_id
)
SELECT f.finding_id AS fid, v.cve_id AS cve, a.hostname,
       ROUND(r.threat_component, 1)   AS minaccia,
       ROUND(r.exposure_component, 1) AS esposiz,
       ROUND(r.business_component, 1) AS business,
       ROUND(r.risk_score, 1)         AS score,
       r.priority AS prio, DATE(r.sla_due_date) AS sla
FROM finding f
JOIN vulnerability v        ON v.vuln_id    = f.vuln_id
JOIN asset a                ON a.asset_id   = f.asset_id
JOIN ultima_valutazione r   ON r.finding_id = f.finding_id
WHERE f.state = 'OPEN'
ORDER BY r.risk_score DESC;

-- 5. Distribuzione delle priorita' --------------------------------------------
WITH ultima_valutazione AS (
  SELECT r.* FROM risk_assessment r
  JOIN (SELECT finding_id, MAX(assessment_id) AS ultimo
        FROM risk_assessment GROUP BY finding_id) u
    ON u.ultimo = r.assessment_id
)
SELECT r.priority AS priorita, COUNT(*) AS findings
FROM finding f JOIN ultima_valutazione r ON r.finding_id = f.finding_id
WHERE f.state = 'OPEN' GROUP BY r.priority ORDER BY r.priority;

-- 6. L'effetto del gate: quanto punteggio ha tolto a ciascun finding ---------
--    score = (minaccia + esposizione + business) x gate x mitigazione.
--    La colonna 'senza_gate' e' la somma grezza: la differenza e' il punteggio
--    che un asset critico NON eredita quando la minaccia e' debole. E' la
--    correzione che ha trasformato il modello additivo in una piramide.
WITH ultima_valutazione AS (
  SELECT r.* FROM risk_assessment r
  JOIN (SELECT finding_id, MAX(assessment_id) AS ultimo
        FROM risk_assessment GROUP BY finding_id) u
    ON u.ultimo = r.assessment_id
)
SELECT v.cve_id AS cve, a.hostname,
       ROUND(r.threat_component,1) AS minaccia, ROUND(r.threat_gate,2) AS gate,
       ROUND(r.threat_component + r.exposure_component + r.business_component, 1)
         AS senza_gate,
       ROUND(r.risk_score,1) AS score,
       ROUND(r.threat_component + r.exposure_component + r.business_component
             - r.risk_score, 1) AS tolto,
       r.priority AS prio
FROM finding f
JOIN vulnerability v      ON v.vuln_id    = f.vuln_id
JOIN asset a              ON a.asset_id   = f.asset_id
JOIN ultima_valutazione r ON r.finding_id = f.finding_id
WHERE f.state = 'OPEN'
ORDER BY tolto DESC LIMIT 12;

-- 7. Le vulnerabilita' con le metriche di minaccia grezze ---------------------
SELECT cve_id AS cve, vpr_v2_score AS vpr, epss_score AS epss, is_kev AS kev,
       patch_available AS patch, SUBSTR(title, 1, 46) AS titolo
FROM vulnerability ORDER BY vpr_v2_score DESC;

-- 8. Il catalogo degli shield Shirudo -----------------------------------------
--    Solo 4 CVE su 15 hanno uno shield: il virtual patching non e' universale.
SELECT cve_id AS cve, name AS shield, target_os_family AS os,
       SUBSTR(payload_sha256, 1, 16) || '...' AS digest, DATE(validated_at) AS validato
FROM shield_catalog ORDER BY cve_id;

-- 9. Che cosa ha fatto l'agente: un run per riga ------------------------------
SELECT run_id AS id, DATETIME(started_at) AS avvio, SUBSTR(user_request, 1, 44) AS domanda,
       stop_reason AS stop, iterations AS iter, tool_calls AS tool,
       tool_errors AS err, total_tokens AS token
FROM agent_run ORDER BY run_id DESC LIMIT 15;

-- 10. I passi di un run, con i tool invocati e l'esito del gate ---------------
--     Sostituire il sottoselect con un run_id preciso se serve.
SELECT step_index AS passo, step_type AS tipo, tool_name AS tool,
       confirmation_outcome AS gate, error_type AS errore, latency_ms AS ms
FROM agent_step WHERE run_id = (SELECT MAX(run_id) FROM agent_run)
ORDER BY step_index;

-- 11. La traccia di audit: ogni azione che ha toccato un host -----------------
SELECT DATETIME(timestamp) AS quando, actor_type AS attore, action AS azione,
       target_id AS bersaglio, outcome AS esito
FROM audit_log ORDER BY log_id DESC LIMIT 20;

-- 12. Costo e affidabilita' aggregati sui run ---------------------------------
SELECT COUNT(*) AS run, SUM(tool_calls) AS tool_calls, SUM(tool_errors) AS errori,
       SUM(total_tokens) AS token, ROUND(SUM(estimated_cost_usd), 6) AS costo_usd,
       ROUND(AVG(iterations), 1) AS iter_medie
FROM agent_run;
