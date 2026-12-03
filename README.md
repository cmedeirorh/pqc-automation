# Post-Quantum Cryptography Automation

Ansible automation for Post-Quantum Cryptography (PQC) compliance on Red Hat Enterprise Linux systems, aligned with the **NSA CNSA 2.0** standard and the **December 2026 NSA Cybersecurity Advisory** ("Immediate Actions to Push Toward Post-Quantum Cryptography").

> **Why now?** On December 2, 2026, the NSA issued an advisory urging _immediate_ acceleration of PQC transitions for National Security Systems (NSS). New cryptographic discoveries by frontier quantum computing companies—combined with ongoing "Harvest Now, Decrypt Later" attacks—make delayed modernization a material security risk. Firmware and hardware roots of trust that ship without PQC support today become permanent liabilities.

---

## What this role does

The `pqc_compliance` role implements a **three-phase compliance model**:

```
Inventory  →  Assess Risk  →  Triage & Implement
```

It then generates a full compliance report (JSON + HTML) covering every cryptographic dependency found on the system.

### Phase 1 — CBOM Discovery

Catalogs all quantum-vulnerable cryptography on each target host, producing the raw data for the **Cryptographic Bill of Materials (CBOM)**. This is the Ansible discovery engine described in the NSA advisory:

- System crypto policy (`update-crypto-policies --show`) and FIPS mode status
- OpenSSL and NSS library versions; OQS provider availability (RHEL 10+)
- SSH host key types, bit sizes, and active daemon algorithm configuration
- User `authorized_keys` key types across all accounts
- TLS certificates — paths, signature algorithms, expiry dates
- Running services with open TLS ports (httpd, nginx, postfix, dovecot, etc.)
- Configuration file scan across `/etc` and `/opt` for banned algorithm strings: MD5, SHA-1, RC4, DES/3DES, TLSv1.0/1.1, SSLv2/3, weak DH groups
- Hardware security modules (HSM), TPM devices, and PKCS#11 tokens
- GPG/RPM signing keys and crypto-related packages installed

Raw CBOM discovery data is saved to `{{ pqc_report_dir }}/cbom_discovery_<hostname>.json`. The formatted CycloneDX 1.6 CBOM is then generated from this data as `cbom_<hostname>_<date>.json`.

### Phase 2 — Assess Risk

Scores every finding against CNSA 2.0 requirements:

| Severity | Score | Action |
|---|---|---|
| Critical | 10 pts | Immediate remediation |
| High | 7 pts | Remediate within 30 days |
| Medium | 4 pts | Remediate within 90 days |
| Low | 1 pt | Monitor and plan transition |

The role computes a weighted aggregate score and prints a summary table at the end of the run.

### Phase 3 — Remediate

Applied only when `pqc_mode: enforce` is set (default is `dry_run`):

| Task file | What it enforces |
|---|---|
| `03_crypto_policy.yml` | Sets `update-crypto-policies --set FUTURE` (or `CNSA` on RHEL 10) |
| `04_ssh_hardening.yml` | Deploys PQC-hybrid KEX SSH drop-in config; ensures Ed25519 host key exists; optionally regenerates weak RSA keys |
| `05_tls_openssl.yml` | Writes CNSA 2.0 OpenSSL config snippet; installs OQS provider on RHEL 10+; enforces TLS 1.2+ |
| `06_certificate_audit.yml` | Audits all found certificates for algorithm and expiry; flags vulnerable/expiring certs |
| `07_service_hardening.yml` | Applies CNSA 2.0 cipher suites to httpd (`ssl.conf`), nginx (`conf.d`), and postfix (`main.cf`) |

### Phase 4 — Report

Generates two report files in `{{ pqc_report_dir }}` (default `/var/log/pqc_compliance/`):

- **JSON** — machine-readable full report with inventory, findings, and compliance checklist
- **HTML** — Red Hat branded report with executive summary, SSH analysis, certificate inventory table, color-coded risk findings, CNSA 2.0 compliance checklist, and prioritized remediation actions

---

## Requirements

| Requirement | Detail |
|---|---|
| Ansible | 2.15 or later |
| Target OS | RHEL 8, 9, or 10 (Rocky/AlmaLinux 8/9 also work) |
| Become | `become: true` required (most tasks need root) |
| Packages | `crypto-policies-scripts`, `openssl`, `nss-tools` — installed automatically by the role |
| RHEL 10 | `oqs-provider` package installed automatically for ML-KEM/ML-DSA support |

No external Ansible collections are required. All tasks use `ansible.builtin.*` modules only.

---

## Repository layout

```
pqc-automation/
├── ansible.cfg                     # Sets roles_path=roles and default inventory; required for playbooks to find the role
├── extensions/
│   └── eda/
│       └── rulebooks/
│           ├── pqc_continuous_compliance.yml  # EDA: watches crypto policy, SSH keys, certs for drift
│           ├── pqc_webhook_remediation.yml    # EDA: webhook-triggered per-host assessment/remediation
│           └── pqc_aap_setup_guide.yml        # Reference: AAP job template configuration guide
├── inventory/
│   └── example_inventory.yml       # Sample inventory with RHEL 8/9, RHEL 10, and Windows groups
├── playbooks/
│   ├── pqc_assessment.yml          # Read-only assessment — auto-selects role by OS family
│   ├── pqc_remediation.yml         # Full enforcement — auto-selects role by OS family
│   ├── pqc_cbom_generate.yml       # Dedicated CBOM generation with controller fetch
│   └── pqc_fleet_assessment.yml    # Fleet-wide parallel assessment + aggregated risk summary
├── templates/
│   └── cbom.json.j2                # CycloneDX 1.6 CBOM template (repo-level, used by CBOM playbook)
└── roles/
    ├── pqc_compliance/             # Linux / RHEL role
    │   ├── defaults/main.yml       # All tunable variables (see Variable Reference below)
    │   ├── vars/main.yml           # Internal algorithm maps and CNSA 2.0 OID tables
    │   ├── meta/main.yml           # Galaxy metadata
    │   ├── handlers/main.yml       # Service restart handlers
    │   ├── tasks/
    │   │   ├── main.yml            # Phase orchestrator
    │   │   ├── 01_inventory_crypto.yml
    │   │   ├── 02_assess_risk.yml
    │   │   ├── 03_crypto_policy.yml
    │   │   ├── 04_ssh_hardening.yml
    │   │   ├── 05_tls_openssl.yml
    │   │   ├── 06_certificate_audit.yml
    │   │   ├── 07_service_hardening.yml
    │   │   └── 08_generate_report.yml
    │   └── templates/
    │       ├── sshd_pqc_hardening.conf.j2   # SSH drop-in config
    │       └── pqc_report.html.j2            # HTML compliance report
    └── pqc_compliance_windows/     # Windows role (Server 2019 / 2022 / 2025)
        ├── defaults/main.yml       # All pqc_win_* variables: Schannel, cipher suites, RDP, IIS, .NET
        ├── vars/main.yml           # Immutable vars: risk scoring, build thresholds, registry paths
        ├── meta/main.yml           # Galaxy metadata
        ├── handlers/main.yml       # Service restart handlers (IIS, WinRM, sshd, RDP)
        ├── tasks/
        │   ├── main.yml            # Phase orchestrator with phase-dependency assertion
        │   ├── 01_cbom_discovery.yml     # PowerShell-based crypto inventory
        │   ├── 02_assess_risk.yml        # CNSA 2.0 risk scoring
        │   ├── 03_schannel_policy.yml    # Schannel protocol hardening via registry
        │   ├── 04_ssh_hardening.yml      # OpenSSH for Windows (if installed)
        │   ├── 05_tls_cipher_suites.yml  # Disable-TlsCipherSuite / Enable-TlsCipherSuite
        │   ├── 06_certificate_audit.yml  # Windows Certificate Store audit
        │   ├── 07_service_hardening.yml  # RDP, IIS, optional FIPS
        │   ├── 08_generate_report.yml    # JSON + HTML report + CBOM trigger
        │   └── 09_generate_cbom.yml      # CycloneDX 1.6 CBOM via template + Python validation
        └── templates/
            ├── cbom.json.j2              # CycloneDX 1.6 CBOM (Windows components)
            └── pqc_report_windows.html.j2  # HTML compliance report (Windows)
```

---

## Quick start

### 1. Clone and configure inventory

```bash
git clone <this-repo>
cd pqc-automation
```

Edit `inventory/example_inventory.yml` with your target hosts. The file ships with examples for RHEL and Windows groups:

```yaml
all:
  children:
    rhel_servers:
      hosts:
        my-server-01:
          ansible_host: 192.168.1.10
      vars:
        ansible_user: ansible
        ansible_become: true
    windows_servers:
      hosts:
        win-server-01:
          ansible_host: 192.168.1.30
      vars:
        ansible_user: Administrator
        ansible_password: "{{ vault_win_admin_password }}"
        ansible_connection: winrm
        ansible_winrm_transport: ntlm
        ansible_port: 5985
```

> **Windows prerequisite:** WinRM must be enabled on Windows targets (`winrm quickconfig`). Encrypt the `ansible_password` with `ansible-vault`. The role does **not** require `become` on Windows — Ansible connects as the specified user over WinRM.

### 2. Run the assessment (read-only, no changes)

```bash
ansible-playbook playbooks/pqc_assessment.yml
```

`ansible.cfg` sets the default inventory to `inventory/example_inventory.yml` and `roles_path` to `roles/`, so no `-i` flag is needed when running from the repo root. The playbook **automatically selects the correct role** based on `ansible_os_family` gathered from each host — `pqc_compliance` for Linux/RHEL and `pqc_compliance_windows` for Windows. This runs all phases but **makes zero changes** (`pqc_mode: dry_run`).

- **Linux reports**: written to `/var/log/pqc_compliance/` on each target host
- **Windows reports**: written to `C:\ProgramData\pqc_compliance\` on each target host

### 3. Review the report

**Linux:**
```bash
scp ansible@my-server-01:/var/log/pqc_compliance/pqc_report_my-server-01_$(date +%Y-%m-%d).html .
open pqc_report_my-server-01_*.html
```

**Windows** (copy report to controller):
```bash
ansible windows_servers -m fetch -a \
  "src=C:\\ProgramData\\pqc_compliance\\pqc_report_win-server-01_$(date +%Y-%m-%d).html dest=./reports/ flat=yes"
open reports/pqc_report_win-server-01_*.html
```

Or read the JSON report directly (Linux):
```bash
ssh ansible@my-server-01 cat /var/log/pqc_compliance/pqc_report_my-server-01_$(date +%Y-%m-%d).json | python3 -m json.tool | less
```

### 4. Apply remediation

After reviewing the report and deciding to enforce changes:

```bash
ansible-playbook playbooks/pqc_remediation.yml
```

The remediation playbook includes OS-specific pre-flight checks:
- **Linux**: asserts RHEL 8+, creates rollback timestamp, applies crypto-policies + SSH hardening
- **Windows**: asserts Windows Server 2019+, hardens Schannel registry, cipher suites, RDP, IIS; post-task notes that **a reboot may be required** for Schannel protocol changes to take full effect

> **SSH warning (Linux):** The SSH hardening task writes a drop-in config to `/etc/ssh/sshd_config.d/90-pqc-hardening.conf` and reloads `sshd`. If you are connecting with a key type that gets restricted (e.g., RSA-1024), ensure you have an Ed25519 key or RSA-3072+ key in `authorized_keys` before running enforce mode.

> **WinRM warning (Windows):** `pqc_win_harden_winrm` defaults to `false` to prevent Ansible losing its own connection. Only set it `true` if you have an alternative management channel available.

---

## Usage patterns

### Assessment only — no enforcement

```bash
ansible-playbook playbooks/pqc_assessment.yml \
  -i inventory/example_inventory.yml
```

### Enforce on a single host

```bash
ansible-playbook playbooks/pqc_remediation.yml \
  -i inventory/example_inventory.yml \
  --limit my-server-01
```

### Enforce with custom crypto policy (RHEL 10 / CNSA)

```bash
ansible-playbook playbooks/pqc_remediation.yml \
  -i inventory/example_inventory.yml \
  -e pqc_target_crypto_policy=CNSA
```

### Skip SSH hardening (apply only crypto policy + TLS)

```bash
ansible-playbook playbooks/pqc_remediation.yml \
  -i inventory/example_inventory.yml \
  -e pqc_harden_sshd=false
```

### Regenerate weak SSH host keys (opt-in)

```bash
ansible-playbook playbooks/pqc_remediation.yml \
  -i inventory/example_inventory.yml \
  -e pqc_ssh_regenerate_weak_host_keys=true
```

### Run inventory + report only (skip remediation phases)

```yaml
# In your playbook or group_vars:
pqc_run_remediation: false
pqc_run_report: true
```

### Use as a role in your own playbook

```yaml
- name: PQC Compliance
  hosts: all
  become: true
  roles:
    - role: pqc_compliance
      vars:
        pqc_mode: enforce
        pqc_target_crypto_policy: FUTURE
        pqc_harden_sshd: true
        pqc_harden_httpd: true
        pqc_ssh_regenerate_weak_host_keys: true
```

---

## Variable reference

All variables are defined in `roles/pqc_compliance/defaults/main.yml` and can be overridden at any Ansible precedence level.

### Phase control

| Variable | Default | Description |
|---|---|---|
| `pqc_mode` | `dry_run` | `dry_run` = inventory and report only; `enforce` = apply all changes |
| `pqc_run_inventory` | `true` | Run Phase 1 (CBOM Discovery — catalog all cryptographic dependencies) |
| `pqc_run_assessment` | `true` | Run Phase 2 (risk assessment). **Requires `pqc_run_inventory: true`** — assessment tasks depend on CBOM discovery data collected in Phase 1 and will fail if discovery did not run. |
| `pqc_run_remediation` | `true` | Run Phase 3 (remediation tasks) |
| `pqc_run_report` | `true` | Run Phase 4 (generate reports) |

### Report settings

| Variable | Default | Description |
|---|---|---|
| `pqc_report_dir` | `/var/log/pqc_compliance` | Directory for report output on target hosts |
| `pqc_report_formats` | `[json, html]` | Report formats to generate |

### Crypto policy

| Variable | Default | Description |
|---|---|---|
| `pqc_target_crypto_policy` | `FUTURE` | Target crypto policy. Use `CNSA` on RHEL 10, `FUTURE` on RHEL 8/9 |
| `pqc_crypto_policy_module` | `""` | Optional subpolicy module (e.g., `NO-SHA1`) |

### SSH hardening

| Variable | Default | Description |
|---|---|---|
| `pqc_harden_sshd` | `true` | Apply SSH hardening config |
| `pqc_ssh_config_path` | `/etc/ssh/sshd_config.d/90-pqc-hardening.conf` | Drop-in config path |
| `pqc_ssh_allowed_kex` | ML-KEM hybrid + classical fallbacks | KEX algorithms written to drop-in config |
| `pqc_ssh_allowed_ciphers` | AES-256-GCM, ChaCha20, AES-256-CTR | Cipher suite |
| `pqc_ssh_allowed_macs` | HMAC-SHA2-512-ETM, HMAC-SHA2-256-ETM, HMAC-SHA2-512 | MAC algorithms |
| `pqc_ssh_min_rsa_bits` | `3072` | Minimum RSA host key size; keys below this are flagged |
| `pqc_ssh_regenerate_weak_host_keys` | `false` | Set `true` to automatically regenerate RSA keys below minimum size |

Default SSH KEX algorithm list (in preference order):

```
mlkem768x25519-sha256           # FIPS 203 hybrid (RHEL 10+)
sntrup761x25519-sha512@openssh.com  # Streamlined NTRU Prime hybrid
curve25519-sha256               # classical fallback
ecdh-sha2-nistp384              # CNSA 2.0 classical (P-384)
diffie-hellman-group16-sha512   # classical last resort (DH group 16)
```

### TLS / OpenSSL

| Variable | Default | Description |
|---|---|---|
| `pqc_min_tls_version` | `1.2` | Minimum TLS version |
| `pqc_enforce_tls13_only` | `false` | Restrict to TLS 1.3 only |
| `pqc_openssl_min_rsa_bits` | `3072` | Minimum RSA key size for TLS |
| `pqc_openssl_min_ec_bits` | `384` | Minimum EC key size (P-384 or higher) |

### Certificate audit

| Variable | Default | Description |
|---|---|---|
| `pqc_cert_scan_paths` | `/etc/pki`, `/etc/ssl`, `/etc/nginx`, `/etc/httpd`, `/etc/letsencrypt` | Directories to scan for `.crt`, `.pem`, `.cer` files |
| `pqc_cert_min_days_valid` | `30` | Certificates with fewer days until expiry are flagged |

### Service hardening

| Variable | Default | Description |
|---|---|---|
| `pqc_harden_httpd` | `true` | Apply CNSA 2.0 cipher suites to Apache httpd `ssl.conf` |
| `pqc_harden_nginx` | `true` | Write `/etc/nginx/conf.d/pqc-ssl-hardening.conf` |
| `pqc_harden_postfix` | `true` | Update `main.cf` TLS settings |
| `pqc_harden_java` | `false` | Harden `java.security` (opt-in) |
| `pqc_java_security_path` | `/etc/java/java-11-openjdk/security/java.security` | Java security file path |

### Config file scanning

| Variable | Default | Description |
|---|---|---|
| `pqc_app_config_scan_paths` | `/etc`, `/opt` | Directories to scan for vulnerable algorithm strings |
| `pqc_app_config_scan_extensions` | `*.conf`, `*.cfg`, `*.ini`, `*.xml`, `*.properties`, `*.json`, `*.yaml`, `*.yml` | File types to scan |
| `pqc_vulnerable_patterns` | 7 patterns (MD5, SHA-1, RC4, DES, TLSv1.0/1.1, SSLv2/3, weak DH) | Regex patterns flagged as CNSA 2.0 violations |

---

## RHEL version notes

### RHEL 8 and RHEL 9

- Use `pqc_target_crypto_policy: FUTURE` — this removes SHA-1, disables TLS 1.0/1.1, requires 2048-bit+ DH groups, and enforces AES-256
- PQC-hybrid SSH KEX (`mlkem768x25519`) requires OpenSSH 9.0+; check your version first with `ssh -V`
- OQS provider is not available; ML-KEM/ML-DSA in TLS requires RHEL 10 or a custom build

### RHEL 10

- Use `pqc_target_crypto_policy: CNSA` for full CNSA 2.0 enforcement
- The role automatically installs `oqs-provider` for ML-KEM, ML-DSA, and SLH-DSA support in OpenSSL
- SSH supports `mlkem768x25519-sha256` natively via OpenSSH 9.6+

---

## Windows role (`pqc_compliance_windows`)

The `pqc_compliance_windows` role targets Windows Server 2019, 2022, and 2025. It follows the same three-phase model as the Linux role and produces identical report formats (JSON, HTML, CycloneDX 1.6 CBOM).

### OS-aware playbook dispatch

Both `pqc_assessment.yml` and `pqc_remediation.yml` automatically run the correct role:

```
ansible_os_family == "RedHat" / "Debian" / "Suse"  →  pqc_compliance       (Linux role, become: true)
ansible_os_family == "Windows"                       →  pqc_compliance_windows  (Windows role, no become)
```

A mixed inventory (Linux + Windows) can be targeted in a single playbook run.

### Windows version notes

| Windows version | TLS 1.3 | ML-KEM hybrid TLS | Build |
|---|---|---|---|
| Server 2019 / Win 10 1809 | Yes (via KB update) | No | 17763 |
| Server 2022 / Win 11 | Yes (native) | No | 20348 |
| Server 2025 / Win 11 24H2 | Yes | Yes (ML-KEM-768) | 26100+ |

The role detects the Windows build number and sets `pqc_inventory.pqc_hybrid_supported` accordingly. PQC hybrid cipher suite checks are only raised as findings on builds ≥ 26100.

### What the Windows role hardens

| Area | Mechanism | CNSA 2.0 target |
|---|---|---|
| TLS protocol versions | Schannel registry (`win_regedit`) | TLS 1.2 + 1.3 only; SSL 2/3, TLS 1.0/1.1 disabled |
| Cipher suites | `Disable-TlsCipherSuite` + registry ordering | AES-256-GCM, ChaCha20; remove RC4, DES, 3DES, NULL |
| Hash algorithms | Schannel registry | SHA-256/384/512 enabled; MD5, SHA-1 disabled |
| .NET strong crypto | Registry (`SchUseStrongCrypto=1`) | Forces .NET apps to use TLS 1.2+ and strong ciphers |
| RDP | Group Policy registry keys | SecurityLayer=2 (TLS), MinEncryptionLevel=3, NLA required |
| IIS | WebAdministration module | sslFlags enforced; relies on Schannel for cipher selection |
| OpenSSH (Windows) | sshd_config drop-in | Same PQC KEX/cipher list as Linux role |
| Certificates | PowerShell `Get-ChildItem Cert:\` | Audits My, Root, CA, WebHosting stores for weak keys and expiry |

### Key Windows variables

| Variable | Default | Description |
|---|---|---|
| `pqc_win_report_dir` | `C:\ProgramData\pqc_compliance` | Report output directory |
| `pqc_win_disable_protocols` | SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 | Protocols to disable in Schannel |
| `pqc_win_enable_protocols` | TLS 1.2, TLS 1.3 | Protocols to explicitly enable |
| `pqc_win_allowed_cipher_suites` | TLS_AES_256_GCM_SHA384, ... | CNSA 2.0 allow-list |
| `pqc_win_banned_cipher_suites` | RC4, DES, NULL, 3DES variants | Suites to disable via PowerShell cmdlets |
| `pqc_win_banned_ciphers` | RC4, DES, NULL, Triple DES 168, ... | Schannel cipher registry entries to set Enabled=0 |
| `pqc_win_banned_hashes` | MD5, SHA | Schannel hash registry entries to set Enabled=0 |
| `pqc_win_min_rsa_bits` | 3072 | Minimum RSA key size flagged in cert audit |
| `pqc_win_harden_rdp` | true | Apply RDP TLS security settings |
| `pqc_win_harden_iis` | true | Apply IIS sslFlags hardening |
| `pqc_win_harden_ssh` | true | Write PQC sshd_config if OpenSSH is installed |
| `pqc_win_harden_winrm` | **false** | Do not harden WinRM — Ansible uses it to connect |
| `pqc_win_enforce_dotnet_strong_crypto` | true | Set `SchUseStrongCrypto=1` in .NET registry |

### Windows report output

- `C:\ProgramData\pqc_compliance\cbom_discovery_<hostname>.json` — raw CBOM discovery data
- `C:\ProgramData\pqc_compliance\pqc_report_<hostname>_<date>.json` — full assessment report
- `C:\ProgramData\pqc_compliance\pqc_report_<hostname>_<date>.html` — HTML report with:
  - Windows build badge and PQC hybrid support indicator
  - Schannel protocol table (per-protocol enable/disable status)
  - Active TLS cipher suite table with CNSA 2.0 compliance badges
  - Windows Certificate Store audit (all stores, weak key / expiry alerts)
  - RDP and TPM/BitLocker panels
  - Risk findings and CNSA 2.0 checklist
  - Remediation action table with copy-paste PowerShell commands
- `C:\ProgramData\pqc_compliance\cbom_<hostname>_<date>.json` — CycloneDX 1.6 CBOM

---

## CNSA 2.0 algorithm requirements

| Use case | Required algorithm | NIST standard |
|---|---|---|
| Symmetric encryption | AES-256 | FIPS 197 |
| Hashing | SHA-384 or SHA-512 | FIPS 180-4 |
| Key exchange | ML-KEM-768 or ML-KEM-1024 (hybrid during transition) | FIPS 203 |
| Digital signatures | ML-DSA-65 or ML-DSA-87 | FIPS 204 |
| Stateless signatures | SLH-DSA-SHA2-128s or stronger | FIPS 205 |

**Transitional period (through ~2030):**
- RSA ≥ 3072 bits acceptable for signatures
- ECDH P-384 acceptable for key exchange
- ECDSA P-384 acceptable for signatures

**Prohibited under CNSA 2.0:**
- MD5, SHA-1 (all uses)
- RC4, DES, 3DES
- SSLv2, SSLv3, TLS 1.0, TLS 1.1
- RSA < 3072 bits
- DH groups 1 and 14

---

## Report output

After each run, two files are created in `{{ pqc_report_dir }}` on each target host:

```
/var/log/pqc_compliance/
├── cbom_discovery_<hostname>.json          # Raw CBOM discovery data (Phase 1 output)
├── cbom_<hostname>_<date>.json             # CycloneDX 1.6 formatted CBOM
├── pqc_report_<hostname>_<date>.json       # Full assessment + findings
└── pqc_report_<hostname>_<date>.html       # Formatted HTML report
```

The HTML report includes:

- **Executive Summary** — risk level badge (Critical/High/Medium/Low), risk score, finding counts
- **System Information** — OS, kernel, crypto policy status, FIPS mode, OQS provider availability
- **OpenSSL & Libraries** — version details, installed crypto packages
- **SSH Analysis** — host key table with PQC-readiness indicators, active daemon config
- **TLS Certificate Inventory** — table of all certificates with algorithm and expiry status
- **Risk Findings** — color-coded table with CNSA 2.0 rationale and remediation steps per finding
- **CNSA 2.0 Compliance Checklist** — pass/fail/review for each CNSA 2.0 control
- **Priority Remediation Actions** — numbered table of actions sorted by severity
- **HSM/TPM** — detected hardware security modules and TPM devices

---

## Cryptographic Bill of Materials (CBOM)

The role can generate a **CycloneDX 1.6 CBOM** — the emerging industry standard for crypto asset inventory, referenced by the NSA and NIST for supply-chain cryptographic visibility. AAP uses CBOMs as the discovery artefact that feeds fleet-wide risk dashboards and PKI migration planning.

### What a CBOM contains

Each CBOM file captures every cryptographic asset found on the host as a structured component:

| Asset type | What is captured |
|---|---|
| `library` | OpenSSL and NSS versions; OQS provider availability |
| `related-crypto-material` | SSH host keys — type, bit size, PQC/CNSA 2.0 annotation |
| `protocol` | SSH daemon active config; system TLS configuration |
| `certificate` | Every X.509 certificate found — quantum-vulnerable and expiry flags |
| `vulnerabilities` | Critical and high risk findings mapped to `CNSA-2.0-*` IDs |

Output format: `cbom_<hostname>_<date>.json` in `{{ pqc_report_dir }}`.

### Generate CBOMs standalone

```bash
# Generate CBOMs for all hosts, fetch copies back to ./cbom-output/ on the controller
ansible-playbook playbooks/pqc_cbom_generate.yml
```

### Enable CBOM output from assessment runs

```bash
ansible-playbook playbooks/pqc_assessment.yml -e pqc_cbom_enabled=true
```

### CBOM variables

| Variable | Default | Description |
|---|---|---|
| `pqc_cbom_enabled` | `true` | Generate a CycloneDX 1.6 CBOM alongside the HTML/JSON reports. Enabled by default — discovery IS CBOM generation. |
| `pqc_cbom_fetch_to_controller` | `false` | Fetch CBOM files back to the Ansible controller after generation |
| `pqc_cbom_local_dir` | `./cbom-output` | Controller-side directory for fetched CBOMs |

---

## AAP Fleet Orchestration

The `pqc_fleet_assessment.yml` playbook is designed to run as an **AAP job template** against large host fleets using `strategy: free` for maximum parallelism. It runs assessment and CBOM generation on every host simultaneously, then aggregates results on the controller into a single fleet risk summary.

```bash
# Run fleet-wide parallel assessment and CBOM generation
ansible-playbook playbooks/pqc_fleet_assessment.yml
```

**Fleet risk summary output (example):**
```
=== PQC Fleet Risk Summary ===
Total hosts assessed: 47
Total vulnerabilities: 183
Critical risk hosts (3): rhel8-legacy-01, rhel8-legacy-02, rhel9-db-prod
High risk hosts (12): ...
==============================
```

### Recommended AAP workflow

Configure this four-node workflow in AAP for gated fleet remediation:

```
[Node 1] PQC | Fleet Assessment     → always
[Node 2] PQC | CBOM Generate        → on success
[Node 3] PQC | Remediation          → manual approval gate ⚠
[Node 4] PQC | Assessment           → post-remediation verification
```

The approval gate on Node 3 ensures a human reviews the CBOM and risk findings before any changes are applied to production systems.

### AAP job template settings

See `extensions/eda/rulebooks/pqc_aap_setup_guide.yml` for the full configuration reference. The three required job templates are:

| Template name | Playbook | Mode |
|---|---|---|
| `PQC \| Assessment` | `playbooks/pqc_assessment.yml` | `dry_run` |
| `PQC \| Remediation` | `playbooks/pqc_remediation.yml` | `enforce` |
| `PQC \| CBOM Generate` | `playbooks/pqc_cbom_generate.yml` | `dry_run` |

---

## Event-Driven Ansible (EDA) — Continuous Compliance

Two EDA rulebooks provide **continuous compliance monitoring** without manual intervention. Once activated in AAP, they watch for cryptographic drift and trigger assessment or remediation automatically.

### `pqc_continuous_compliance.yml`

Three monitoring plays run permanently:

| Play | Source | Trigger | Action |
|---|---|---|---|
| Crypto policy drift | `watchdog` on `/etc/crypto-policies/state/CURRENT.pol` | File modified/created | Run `PQC \| Assessment` |
| Scheduled assessment | `cron` — daily at 02:00 | Timer | Run `PQC \| CBOM Generate` |
| SSH key drift | `watchdog` on `/etc/ssh/ssh_host_*_key.pub` and `~/.ssh/authorized_keys` | File modified/created/deleted | Run `PQC \| Assessment` |
| Certificate expiry | `cron` — weekly Monday 06:00 | Timer | Run `PQC \| Assessment` with `pqc_cert_min_days_valid: 60` |

### `pqc_webhook_remediation.yml`

Listens on port `5001` for webhook payloads from SIEM tools, ticketing systems, or vulnerability scanners:

```bash
# Trigger an assessment on a specific host
curl -X POST http://eda-host:5001/endpoint \
  -H 'Content-Type: application/json' \
  -d '{"host": "rhel9-prod-01.example.com", "action": "assess"}'

# Trigger remediation on a specific host
curl -X POST http://eda-host:5001/endpoint \
  -H 'Content-Type: application/json' \
  -d '{"host": "rhel9-prod-01.example.com", "action": "remediate", "policy": "FUTURE"}'

# Trigger CBOM generation on a specific host
curl -X POST http://eda-host:5001/endpoint \
  -H 'Content-Type: application/json' \
  -d '{"host": "rhel9-prod-01.example.com", "action": "cbom"}'
```

### Activating EDA rulebooks in AAP

1. Import this project into AAP as a **Project** (SCM type: Git)
2. Create the three job templates listed above
3. Navigate to **Event-Driven Ansible → Rulebook Activations → Create**
4. Select the rulebook file and set:

```yaml
# EDA activation variables
eda_aap_organization: Default
eda_webhook_port: 5001
```

5. Use a **Decision Environment** that includes the `ansible.eda` collection (included in AAP 2.4+)

---

## Rollback

If a change causes an issue, here are the manual rollback steps:

**Crypto policy:**
```bash
update-crypto-policies --set DEFAULT
```

**SSH hardening:**
```bash
rm /etc/ssh/sshd_config.d/90-pqc-hardening.conf
systemctl reload sshd
```

**nginx:**
```bash
rm /etc/nginx/conf.d/pqc-ssl-hardening.conf
systemctl reload nginx
```

**httpd / postfix:** Restore from the `.bak` backup files the role creates automatically (the `backup: true` option is set on all file modifications):
```bash
# Example — find and restore the most recent backup
ls -lt /etc/httpd/conf.d/ssl.conf*
cp /etc/httpd/conf.d/ssl.conf.YYYY-MM-DD@HH:MM:SS~ /etc/httpd/conf.d/ssl.conf
systemctl reload httpd
```

---

## Compliance references

| Document | Link |
|---|---|
| NSA December 2026 Advisory | https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/ |
| NSA CSA: Immediate Actions Toward PQC | https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF |
| Red Hat RHEL 10 PQC | https://www.redhat.com/en/technologies/linux-platforms/enterprise-linux-10/post-quantum-cryptography |
| Red Hat PQC Blog | https://www.redhat.com/en/blog/how-red-hat-integrating-post-quantum-cryptography-our-products |
| NIST FIPS 203 (ML-KEM) | https://csrc.nist.gov/pubs/fips/203/final |
| NIST FIPS 204 (ML-DSA) | https://csrc.nist.gov/pubs/fips/204/final |
| NIST FIPS 205 (SLH-DSA) | https://csrc.nist.gov/pubs/fips/205/final |

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
