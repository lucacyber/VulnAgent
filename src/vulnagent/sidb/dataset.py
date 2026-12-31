"""Synthetic dataset for Sintesi Digitale S.r.l.

Everything here is invented. In particular **all CVE identifiers are fictitious**: they
use the ``CVE-2026-9xxxx`` range and do not correspond to any real advisory. Product
names, score distributions and the shape of the inventory are realistic so that the
behaviour of the risk engine is meaningful, but no real vulnerability data, no real
personal data and no confidential company data is present, as the Project Work brief
requires.

The company: a 45-person Italian ICT and cybersecurity consultancy that runs its own
infrastructure and sells Vulnerability Management as a managed service.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

#: Reference instant of the synthetic scan. Fixed rather than "now" so that the seeded
#: database, the recorded exports and the generated tool reference are byte-for-byte
#: reproducible: a timestamp taken at seed time makes `docs/tools.md` drift on every run
#: and turns a documentation check into noise.
SCAN_REFERENCE = datetime(2026, 12, 20, 6, 30, tzinfo=timezone.utc)

# --------------------------------------------------------------------------------------
# Business services  (name, tier, rto_hours, rpo_hours, description)
# --------------------------------------------------------------------------------------

BUSINESS_SERVICES: list[dict] = [
    {
        "name": "Portale Clienti",
        "rpo_hours": 1,
        "rto_hours": 4,
        "mtd_hours": 8,
        "description": "Customer-facing portal: ticketing, reports and deliverables. "
                       "BIA value 8 (Molto alta).",
    },
    {
        "name": "Piattaforma SOC",
        "rpo_hours": 0.25,
        "rto_hours": 2,
        "mtd_hours": 4,
        "description": "Log collection, SIEM and detection platform for managed "
                       "customers. BIA value 10 (Vitale): a blind SOC breaches the "
                       "service contract within hours.",
    },
    {
        "name": "ERP e Fatturazione",
        "rpo_hours": 4,
        "rto_hours": 8,
        "mtd_hours": 24,
        "description": "Accounting, invoicing and project time tracking. BIA value 7 (Alta).",
    },
    {
        "name": "Collaboration e Posta",
        "rpo_hours": 8,
        "rto_hours": 12,
        "mtd_hours": 48,
        "description": "Mail, file sharing and internal collaboration. BIA value 6 "
                       "(Medio-alta).",
    },
    {
        "name": "Sito Istituzionale",
        "rpo_hours": 24,
        "rto_hours": 24,
        "mtd_hours": 120,
        "description": "Public website and marketing content. BIA value 5 (Media).",
    },
    {
        "name": "Ambiente di Sviluppo",
        "rpo_hours": 48,
        "rto_hours": 72,
        "mtd_hours": 240,
        "description": "CI/CD, source control, developer sandboxes and the staging "
                       "copies of the production services. BIA value 3 (Bassa). Staging "
                       "systems belong here and not to the service they mirror: the "
                       "business impact analysis is done on the service that is actually "
                       "delivered.",
    },
]

# --------------------------------------------------------------------------------------
# Owner groups  (teams, never natural persons)
# --------------------------------------------------------------------------------------

OWNER_GROUPS: list[dict] = [
    {
        "name": "Team Infrastruttura",
        "mailbox": "infrastruttura@sintesi-digitale.example",
        "escalation_group": "IT Manager",
    },
    {
        "name": "Team Applicativo",
        "mailbox": "applicativi@sintesi-digitale.example",
        "escalation_group": "IT Manager",
    },
    {
        "name": "SOC - Security Operations",
        "mailbox": "soc@sintesi-digitale.example",
        "escalation_group": "CISO",
    },
    {
        "name": "Team Sviluppo",
        "mailbox": "sviluppo@sintesi-digitale.example",
        "escalation_group": "Head of Engineering",
    },
    {
        "name": "Fornitore MSP Esterno",
        "mailbox": "service-desk@msp-partner.example",
        "escalation_group": "Contract Manager",
    },
]

# --------------------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------------------

ASSETS: list[dict] = [
    {
        "hostname": "srv-web-prod-01", "criticality_adjustment": -1, "ip_address": "10.20.10.11",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "5.15.0-105",
        "environment": "production", "exposure": "internet",
        "service": "Portale Clienti", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 02:00-04:00 CET", "patch_group": "web-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-web-prod-02", "criticality_adjustment": -1, "ip_address": "10.20.10.12",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "5.15.0-105",
        "environment": "production", "exposure": "internet",
        "service": "Portale Clienti", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 02:00-04:00 CET", "patch_group": "web-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-app-prod-01", "criticality_adjustment": 0, "ip_address": "10.20.20.21",
        "os_family": "Red Hat Enterprise Linux", "os_version": "9.3",
        "kernel_version": "5.14.0-362", "environment": "production", "exposure": "dmz", "service": "Portale Clienti", "owner": "Team Applicativo",
        "maintenance_window": "Sat 23:00-02:00 CET", "patch_group": "app-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-db-prod-01", "criticality_adjustment": 1, "ip_address": "10.20.30.31",
        "os_family": "Red Hat Enterprise Linux", "os_version": "9.3",
        "kernel_version": "5.14.0-362", "environment": "production", "exposure": "internal", "service": "ERP e Fatturazione",
        "owner": "Team Infrastruttura", "maintenance_window": "Sun 04:00-06:00 CET",
        "patch_group": "db-prod", "shirudo_enabled": False,
    },
    {
        "hostname": "srv-erp-prod-01", "criticality_adjustment": 1, "ip_address": "10.20.20.22",
        "os_family": "Windows Server", "os_version": "2019", "kernel_version": None,
        "environment": "production", "exposure": "internal",
        "service": "ERP e Fatturazione", "owner": "Fornitore MSP Esterno",
        "maintenance_window": "Sun 06:00-09:00 CET", "patch_group": "win-prod",
        "shirudo_enabled": False,
    },
    {
        "hostname": "srv-siem-prod-01", "criticality_adjustment": 0, "ip_address": "10.20.40.41",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "6.5.0-35",
        "environment": "production", "exposure": "internal",
        "service": "Piattaforma SOC", "owner": "SOC - Security Operations",
        "maintenance_window": "none - 24/7 service", "patch_group": "soc-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-es-prod-01", "criticality_adjustment": -1, "ip_address": "10.20.40.42",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "6.5.0-35",
        "environment": "production", "exposure": "dmz",
        "service": "Piattaforma SOC", "owner": "SOC - Security Operations",
        "maintenance_window": "none - 24/7 service", "patch_group": "soc-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-mail-prod-01", "criticality_adjustment": 0, "ip_address": "10.20.50.51",
        "os_family": "Debian", "os_version": "12", "kernel_version": "6.1.0-18",
        "environment": "production", "exposure": "dmz",
        "service": "Collaboration e Posta", "owner": "Team Infrastruttura",
        "maintenance_window": "Sat 22:00-23:30 CET", "patch_group": "mail-prod",
        "shirudo_enabled": False,
    },
    {
        "hostname": "srv-proxy-prod-01", "criticality_adjustment": -1, "ip_address": "10.20.10.13",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "5.15.0-105",
        "environment": "production", "exposure": "internet",
        "service": "Collaboration e Posta", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 02:00-04:00 CET", "patch_group": "web-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-vpn-prod-01", "criticality_adjustment": 1, "ip_address": "10.20.10.14",
        "os_family": "Ubuntu", "os_version": "20.04 LTS", "kernel_version": "5.4.0-182",
        "environment": "production", "exposure": "internet",
        "service": "Piattaforma SOC", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 01:00-02:00 CET", "patch_group": "edge-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-cms-prod-01", "criticality_adjustment": 0, "ip_address": "10.20.10.15",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "5.15.0-105",
        "environment": "production", "exposure": "internet",
        "service": "Sito Istituzionale", "owner": "Team Applicativo",
        "maintenance_window": "weekdays 19:00-21:00 CET", "patch_group": "web-prod",
        "shirudo_enabled": True,
    },
    {
        "hostname": "srv-file-prod-01", "criticality_adjustment": 0, "ip_address": "10.20.30.32",
        "os_family": "Windows Server", "os_version": "2022", "kernel_version": None,
        "environment": "production", "exposure": "internal",
        "service": "Collaboration e Posta", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 06:00-09:00 CET", "patch_group": "win-prod",
        "shirudo_enabled": False,
    },
    {
        "hostname": "srv-app-stag-01", "criticality_adjustment": 0, "ip_address": "10.21.20.21",
        "os_family": "Red Hat Enterprise Linux", "os_version": "9.3",
        "kernel_version": "5.14.0-362", "environment": "staging", "exposure": "internal",
        "service": "Ambiente di Sviluppo", "owner": "Team Applicativo",
        "maintenance_window": "anytime", "patch_group": "app-stag", "shirudo_enabled": True,
    },
    {
        "hostname": "srv-db-stag-01", "criticality_adjustment": 0, "ip_address": "10.21.30.31",
        "os_family": "Red Hat Enterprise Linux", "os_version": "9.3",
        "kernel_version": "5.14.0-362", "environment": "staging", "exposure": "internal",
        "service": "Ambiente di Sviluppo", "owner": "Team Applicativo",
        "maintenance_window": "anytime", "patch_group": "db-stag", "shirudo_enabled": False,
    },
    {
        "hostname": "srv-ci-dev-01", "criticality_adjustment": 0, "ip_address": "10.22.60.61",
        "os_family": "Ubuntu", "os_version": "24.04 LTS", "kernel_version": "6.8.0-41",
        "environment": "development", "exposure": "internal",
        "service": "Ambiente di Sviluppo", "owner": "Team Sviluppo",
        "maintenance_window": "anytime", "patch_group": "dev", "shirudo_enabled": True,
    },
    {
        "hostname": "srv-git-dev-01", "criticality_adjustment": 0, "ip_address": "10.22.60.62",
        "os_family": "Ubuntu", "os_version": "24.04 LTS", "kernel_version": "6.8.0-41",
        "environment": "development", "exposure": "dmz",
        "service": "Ambiente di Sviluppo", "owner": "Team Sviluppo",
        "maintenance_window": "anytime", "patch_group": "dev", "shirudo_enabled": False,
    },
    {
        "hostname": "srv-bkp-prod-01", "criticality_adjustment": 1, "ip_address": "10.20.30.33",
        "os_family": "Debian", "os_version": "12", "kernel_version": "6.1.0-18",
        "environment": "production", "exposure": "internal",
        "service": "ERP e Fatturazione", "owner": "Team Infrastruttura",
        "maintenance_window": "Sun 04:00-06:00 CET", "patch_group": "bkp-prod",
        "shirudo_enabled": False,
    },
    {
        "hostname": "srv-monitor-prod-01", "criticality_adjustment": -1, "ip_address": "10.20.40.43",
        "os_family": "Ubuntu", "os_version": "22.04 LTS", "kernel_version": "6.5.0-35",
        "environment": "production", "exposure": "internal",
        "service": "Piattaforma SOC", "owner": "SOC - Security Operations",
        "maintenance_window": "Sat 20:00-22:00 CET", "patch_group": "soc-prod",
        "shirudo_enabled": True,
    },
]

# --------------------------------------------------------------------------------------
# Vulnerabilities.  FICTITIOUS CVE IDENTIFIERS - see the module docstring.
# --------------------------------------------------------------------------------------

VULNERABILITIES: list[dict] = [
    {
        "cve_id": "CVE-2026-90001", "plugin_id": 918001,
        "title": "Unauthenticated remote code execution in JVM Base64 decoding path",
        "affected_product": "Elasticsearch 8.x", "cvss_v3_score": 9.8, "cvss_v4_score": 9.6,
        "epss_score": 0.84, "vpr_v2_score": 9.7, "vpr_v2_severity": "Critical",
        "is_kev": True, "patch_available": False,
        "patch_reference": None, "published_date": date(2026, 12, 8),
        "description": "A crafted payload reaching the Base64 decoder allows arbitrary code "
                       "execution in the JVM process. No vendor fix is published yet.",
    },
    {
        "cve_id": "CVE-2026-90002", "plugin_id": 918002,
        "title": "Pre-authentication memory corruption in SSH key exchange",
        "affected_product": "OpenSSH 9.2", "cvss_v3_score": 8.1, "cvss_v4_score": 8.3,
        "epss_score": 0.42, "vpr_v2_score": 8.4, "vpr_v2_severity": "High",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to OpenSSH 9.6p2 or apply the distribution backport.",
        "published_date": date(2026, 11, 30),
        "description": "An attacker can corrupt heap memory before authentication completes.",
    },
    {
        "cve_id": "CVE-2026-90003", "plugin_id": 918003,
        "title": "HTTP/3 request smuggling in reverse proxy mode",
        "affected_product": "nginx 1.25", "cvss_v3_score": 7.5, "cvss_v4_score": 7.4,
        "epss_score": 0.21, "vpr_v2_score": 7.1, "vpr_v2_severity": "High",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to nginx 1.25.6.", "published_date": date(2026, 11, 20),
        "description": "Inconsistent header parsing allows a request to be split across "
                       "upstream connections.",
    },
    {
        "cve_id": "CVE-2026-90004", "plugin_id": 918004,
        "title": "Local privilege escalation through asynchronous I/O ring buffers",
        "affected_product": "Linux kernel 5.15 - 6.8", "cvss_v3_score": 7.8,
        "cvss_v4_score": None, "epss_score": 0.11, "vpr_v2_score": 7.6,
        "vpr_v2_severity": "High", "is_kev": True, "patch_available": False,
        "patch_reference": None, "published_date": date(2026, 12, 12),
        "description": "A race in the asynchronous I/O subsystem lets a local user gain root. "
                       "Distribution kernels are still being rebuilt.",
    },
    {
        "cve_id": "CVE-2026-90005", "plugin_id": 918005,
        "title": "Authentication bypass in SCRAM handshake",
        "affected_product": "PostgreSQL 15", "cvss_v3_score": 9.1, "cvss_v4_score": 9.0,
        "epss_score": 0.33, "vpr_v2_score": 8.8, "vpr_v2_severity": "High",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Apply PostgreSQL 15.8.", "published_date": date(2026, 11, 14),
        "description": "A malformed handshake can be replayed to authenticate as another role.",
    },
    {
        "cve_id": "CVE-2026-90006", "plugin_id": 918006,
        "title": "Information disclosure in SMB signing negotiation",
        "affected_product": "Windows Server 2019/2022", "cvss_v3_score": 5.9,
        "cvss_v4_score": None, "epss_score": 0.04, "vpr_v2_score": 4.8,
        "vpr_v2_severity": "Medium", "is_kev": False, "patch_available": True,
        "patch_reference": "Install the December 2026 cumulative update.",
        "published_date": date(2026, 12, 9),
        "description": "Session metadata leaks to an unauthenticated peer.",
    },
    {
        "cve_id": "CVE-2026-90007", "plugin_id": 918007,
        "title": "Deserialization of untrusted data in session manager",
        "affected_product": "Apache Tomcat 10.1", "cvss_v3_score": 9.8, "cvss_v4_score": 9.7,
        "epss_score": 0.67, "vpr_v2_score": 9.4, "vpr_v2_severity": "Critical",
        "is_kev": True, "patch_available": True,
        "patch_reference": "Upgrade to Tomcat 10.1.35.", "published_date": date(2026, 12, 2),
        "description": "A serialized session object is deserialized without a class allow-list.",
    },
    {
        "cve_id": "CVE-2026-90008", "plugin_id": 918008,
        "title": "Denial of service parsing malformed certificates",
        "affected_product": "OpenSSL 3.0", "cvss_v3_score": 5.3, "cvss_v4_score": None,
        "epss_score": 0.02, "vpr_v2_score": 3.9, "vpr_v2_severity": "Low",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to OpenSSL 3.0.16.", "published_date": date(2026, 10, 28),
        "description": "An unbounded loop in certificate chain parsing consumes CPU.",
    },
    {
        "cve_id": "CVE-2026-90009", "plugin_id": 918009,
        "title": "Stored cross-site scripting in dashboard annotations",
        "affected_product": "Grafana 10", "cvss_v3_score": 6.1, "cvss_v4_score": None,
        "epss_score": 0.01, "vpr_v2_score": 4.1, "vpr_v2_severity": "Medium",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to Grafana 10.4.9.", "published_date": date(2026, 11, 5),
        "description": "Annotation text is rendered without escaping for other viewers.",
    },
    {
        "cve_id": "CVE-2026-90010", "plugin_id": 918010,
        "title": "Path traversal in share name handling",
        "affected_product": "Samba 4.17", "cvss_v3_score": 7.5, "cvss_v4_score": None,
        "epss_score": 0.08, "vpr_v2_score": 6.2, "vpr_v2_severity": "Medium",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to Samba 4.17.12.", "published_date": date(2026, 11, 18),
        "description": "A crafted share name escapes the configured export root.",
    },
    {
        "cve_id": "CVE-2026-90011", "plugin_id": 918011,
        "title": "Buffer overflow in hostname resolution",
        "affected_product": "glibc 2.35", "cvss_v3_score": 8.8, "cvss_v4_score": None,
        "epss_score": 0.15, "vpr_v2_score": 7.9, "vpr_v2_severity": "High",
        "is_kev": False, "patch_available": False, "patch_reference": None,
        "published_date": date(2026, 12, 15),
        "description": "A long DNS response overflows a stack buffer in the resolver. "
                       "Distribution packages are not yet available.",
    },
    {
        "cve_id": "CVE-2026-90012", "plugin_id": 918012,
        "title": "Arbitrary file read through build artifact endpoint",
        "affected_product": "Jenkins LTS 2.440", "cvss_v3_score": 9.8, "cvss_v4_score": None,
        "epss_score": 0.55, "vpr_v2_score": 8.6, "vpr_v2_severity": "High",
        "is_kev": True, "patch_available": True,
        "patch_reference": "Upgrade to Jenkins LTS 2.452.3.", "published_date": date(2026, 11, 26),
        "description": "The artifact endpoint does not canonicalise the requested path.",
    },
    {
        "cve_id": "CVE-2026-90013", "plugin_id": 918013,
        "title": "Remote command execution in message transport agent",
        "affected_product": "Exim 4.96", "cvss_v3_score": 9.8, "cvss_v4_score": 9.8,
        "epss_score": 0.72, "vpr_v2_score": 9.5, "vpr_v2_severity": "Critical",
        "is_kev": True, "patch_available": True,
        "patch_reference": "Upgrade to Exim 4.98.", "published_date": date(2026, 12, 4),
        "description": "A crafted SMTP command is passed to a shell without quoting.",
    },
    {
        "cve_id": "CVE-2026-90014", "plugin_id": 918014,
        "title": "Header injection in load balancer forwarding rules",
        "affected_product": "HAProxy 2.8", "cvss_v3_score": 6.5, "cvss_v4_score": None,
        "epss_score": 0.03, "vpr_v2_score": 5.1, "vpr_v2_severity": "Medium",
        "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to HAProxy 2.8.11.", "published_date": date(2026, 10, 15),
        "description": "Trailing whitespace in a header name is forwarded verbatim.",
    },
    {
        "cve_id": "CVE-2026-90015", "plugin_id": 918015,
        "title": "Path traversal in object storage gateway",
        "affected_product": "MinIO RELEASE.2026-09", "cvss_v3_score": 7.5,
        "cvss_v4_score": None, "epss_score": 0.09, "vpr_v2_score": 6.5,
        "vpr_v2_severity": "Medium", "is_kev": False, "patch_available": True,
        "patch_reference": "Upgrade to RELEASE.2026-11-20.", "published_date": date(2026, 11, 22),
        "description": "Object keys containing encoded separators escape the bucket prefix.",
    },
]

# --------------------------------------------------------------------------------------
# Shield catalogue: signed Shirudo micro-patches the security team has already built.
# --------------------------------------------------------------------------------------

SHIELDS: list[dict] = [
    {
        "cve_id": "CVE-2026-90001", "name": "es-base64-input-guard",
        "upatch_ref": "oci://registry.sintesi-digitale.example/shields/es-base64-guard:1.2.0",
        "unload_ref": "oci://registry.sintesi-digitale.example/shields/es-base64-guard-unload:1.2.0",
        "payload_sha256": "020f5a35ac4f56d25213a344e27e3405e25d66d5af1573f80b772a9439fc4f0a",
        "version": "1.2.0", "target_os_family": "Ubuntu", "target_kernel_min": "5.15",
        "signature_key_id": "soc-shield-signing-2026-A",
        "validated_at": date(2026, 12, 10),
        "tested_on": "srv-es-prod-01 (staging clone), 4h soak with production traffic replay",
        "notes": "Adds a length and alphabet check in front of the Base64 decoder and "
                 "attaches to the running JVM; no restart required.",
    },
    {
        "cve_id": "CVE-2026-90004", "name": "iouring-syscall-restrict",
        "upatch_ref": "oci://registry.sintesi-digitale.example/shields/iouring-restrict:0.9.1",
        "unload_ref": "oci://registry.sintesi-digitale.example/shields/iouring-restrict-unload:0.9.1",
        "payload_sha256": "8135531deedf718ed6f53b9c01daf87b720f08f158d829114e539e884bf959b6",
        "version": "0.9.1", "target_os_family": "Ubuntu", "target_kernel_min": "5.15",
        "signature_key_id": "soc-shield-signing-2026-A",
        "validated_at": date(2026, 12, 16),
        "tested_on": "srv-ci-dev-01, exploit PoC blocked, no regression on CI workloads",
        "notes": "Denies the vulnerable opcode combination for non-root callers.",
    },
    {
        "cve_id": "CVE-2026-90004", "name": "iouring-syscall-restrict-deb",
        "upatch_ref": "oci://registry.sintesi-digitale.example/shields/iouring-restrict-deb:0.9.1",
        "unload_ref": "oci://registry.sintesi-digitale.example/shields/iouring-restrict-deb-unload:0.9.1",
        "payload_sha256": "a0a55504787c471a74578e2aa5c3ea12b9f3e52eb044bc6dc74e2d59f83de5bb",
        "version": "0.9.1", "target_os_family": "Debian", "target_kernel_min": "6.1",
        "signature_key_id": "soc-shield-signing-2026-A",
        "validated_at": date(2026, 12, 17), "tested_on": "srv-bkp-prod-01 (clone)",
        "notes": "Debian 12 build of the same guard.",
    },
    {
        "cve_id": "CVE-2026-90007", "name": "tomcat-deserialization-guard",
        "upatch_ref": "oci://registry.sintesi-digitale.example/shields/tomcat-deser-guard:2.0.0",
        "unload_ref": "oci://registry.sintesi-digitale.example/shields/tomcat-deser-guard-unload:2.0.0",
        "payload_sha256": "c6d9535fee737b74e7e00d882c142d06c16823b847d537c60525e7d115a3aaba",
        "version": "2.0.0", "target_os_family": "Red Hat Enterprise Linux",
        "target_kernel_min": "5.14", "signature_key_id": "soc-shield-signing-2026-A",
        "validated_at": date(2026, 12, 5),
        "tested_on": "srv-app-stag-01, full functional regression suite green",
        "notes": "Blocks deserialization of the vulnerable class. A vendor patch exists: "
                 "use this only to cover the window until the maintenance slot.",
    },
    {
        "cve_id": "CVE-2026-90011", "name": "glibc-resolver-length-guard",
        "upatch_ref": "oci://registry.sintesi-digitale.example/shields/glibc-resolv-guard:1.0.0",
        "unload_ref": "oci://registry.sintesi-digitale.example/shields/glibc-resolv-guard-unload:1.0.0",
        "payload_sha256": "489405f72c9ef7ccff8a2a0082d265a99fd9868ac6d80a9edf0767e07c367263",
        "version": "1.0.0", "target_os_family": "Ubuntu", "target_kernel_min": "5.4",
        "signature_key_id": "soc-shield-signing-2026-B",
        "validated_at": date(2026, 12, 18),
        "tested_on": "srv-monitor-prod-01, DNS-heavy workload, no measurable latency change",
        "notes": "Bounds the response length before it reaches the vulnerable copy.",
    },
]

# --------------------------------------------------------------------------------------
# Finding map: which CVE affects which host.
# Entries flagged ``new`` appear only in the full export, so that a sync run has a
# genuine delta to discover.
# --------------------------------------------------------------------------------------

FINDINGS: list[dict] = [
    # Baseline: already known to the information system
    {"host": "srv-es-prod-01", "cve": "CVE-2026-90001", "new": False},
    {"host": "srv-siem-prod-01", "cve": "CVE-2026-90001", "new": False},
    {"host": "srv-vpn-prod-01", "cve": "CVE-2026-90002", "new": False},
    {"host": "srv-web-prod-01", "cve": "CVE-2026-90002", "new": False},
    {"host": "srv-web-prod-02", "cve": "CVE-2026-90002", "new": False},
    {"host": "srv-git-dev-01", "cve": "CVE-2026-90002", "new": False},
    {"host": "srv-web-prod-01", "cve": "CVE-2026-90003", "new": False},
    {"host": "srv-web-prod-02", "cve": "CVE-2026-90003", "new": False},
    {"host": "srv-proxy-prod-01", "cve": "CVE-2026-90003", "new": False},
    {"host": "srv-cms-prod-01", "cve": "CVE-2026-90003", "new": False},
    {"host": "srv-db-prod-01", "cve": "CVE-2026-90005", "new": False},
    {"host": "srv-db-stag-01", "cve": "CVE-2026-90005", "new": False},
    {"host": "srv-erp-prod-01", "cve": "CVE-2026-90006", "new": False},
    {"host": "srv-file-prod-01", "cve": "CVE-2026-90006", "new": False},
    {"host": "srv-app-prod-01", "cve": "CVE-2026-90007", "new": False},
    {"host": "srv-app-stag-01", "cve": "CVE-2026-90007", "new": False},
    {"host": "srv-web-prod-01", "cve": "CVE-2026-90008", "new": False},
    {"host": "srv-mail-prod-01", "cve": "CVE-2026-90008", "new": False},
    {"host": "srv-bkp-prod-01", "cve": "CVE-2026-90008", "new": False},
    {"host": "srv-monitor-prod-01", "cve": "CVE-2026-90009", "new": False},
    {"host": "srv-file-prod-01", "cve": "CVE-2026-90010", "new": False},
    {"host": "srv-bkp-prod-01", "cve": "CVE-2026-90010", "new": False},
    {"host": "srv-ci-dev-01", "cve": "CVE-2026-90012", "new": False},
    {"host": "srv-mail-prod-01", "cve": "CVE-2026-90013", "new": False},
    {"host": "srv-proxy-prod-01", "cve": "CVE-2026-90014", "new": False},
    {"host": "srv-bkp-prod-01", "cve": "CVE-2026-90015", "new": False},
    {"host": "srv-cms-prod-01", "cve": "CVE-2026-90009", "new": False},
    {"host": "srv-app-prod-01", "cve": "CVE-2026-90008", "new": False},
    # Delta: discovered by the most recent scan, surfaced only by a sync
    {"host": "srv-web-prod-01", "cve": "CVE-2026-90004", "new": True},
    {"host": "srv-web-prod-02", "cve": "CVE-2026-90004", "new": True},
    {"host": "srv-vpn-prod-01", "cve": "CVE-2026-90004", "new": True},
    {"host": "srv-ci-dev-01", "cve": "CVE-2026-90004", "new": True},
    {"host": "srv-monitor-prod-01", "cve": "CVE-2026-90011", "new": True},
    {"host": "srv-proxy-prod-01", "cve": "CVE-2026-90011", "new": True},
    {"host": "srv-vpn-prod-01", "cve": "CVE-2026-90011", "new": True},
    {"host": "srv-siem-prod-01", "cve": "CVE-2026-90009", "new": True},
]


def asset_by_hostname(hostname: str) -> dict:
    for asset in ASSETS:
        if asset["hostname"] == hostname:
            return asset
    raise KeyError(hostname)


def vulnerability_by_cve(cve_id: str) -> dict:
    for vuln in VULNERABILITIES:
        if vuln["cve_id"] == cve_id:
            return vuln
    raise KeyError(cve_id)
