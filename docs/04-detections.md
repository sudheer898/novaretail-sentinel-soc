# Detections (R01–R11)

All rules are **scheduled analytics rules**. Their KQL lives in `detections/Rxx-*.kql`, and
`detections/soc.bicep` deploys them with the tactics, techniques, severity, schedule and entity
mapping below. To test a rule by hand, paste its `.kql` into **Sentinel → Logs**.

| Rule | Runs every / looks back | Severity | Entities |
| --- | --- | --- | --- |
| R01 | 10 min / 10 min | Medium | IP, host |
| R02 | 15 min / 1 h | High | Account, host, IP |
| R03 | 10 min / 10 min | Medium | IP, host |
| R04 | 30 min / 30 min | High | IP |
| R05–R10 | see `soc.bicep` | Low–High | Account, host |
| R11 | see `soc.bicep` | Medium | Account, IP |

---

### R01 RDP/SMB brute force (T1110.001)
**Logic:** 10 or more `4625` failed logons from one source IP against one host in a 10-minute bin.
**False positives:** a user with a stale saved password on a mapped drive, or vulnerability scanners.
**Tuning:** exclude known scanner IPs with a watchlist, and raise the threshold on jump hosts.
**Response:** AR1 → `pb-block-attacker-ip`.

### R02 Brute force followed by success (T1110 + T1078)
**Logic:** an IP + account pair with 10 or more failures, followed by a `4624` success
(logon type 3 or 10) from the same pair after the last failure.
**Why High:** this is the point where a guessed password became a working session.
**Response:** AR1 blocks the IP. The analyst should also reset the account and review its activity.

### R03 SSH brute force (T1110.001)
**Logic:** 10 or more `Failed password` / `Invalid user` syslog lines from one IP in 10 minutes. The
source IP and user are extracted with regex.
**Notes:** on an internet-exposed VM, this usually fires within hours from real scanners.
**Response:** AR1 → `pb-block-attacker-ip`.

### R04 Entra ID password spray (T1110.003)
**Logic:** one IP with result `50126` (invalid username or password) against 5 or more distinct users
in 30 minutes.
**Why it differs from brute force:** a spray tries a few passwords across many accounts, which stays
under per-account lockout limits.
**Response:** AR2 → `pb-contain-user` (with approval).

### R05 Local account created (T1136.001)
**Logic:** any `4720`. It returns who created the account and the new account name.
**Tuning:** in production, exclude provisioning service accounts.

### R06 Added to local Administrators (T1098)
**Logic:** `4732` where the group SID is `S-1-5-32-544` (BUILTIN\Administrators).
**Response:** AR2 → `pb-contain-user` (with approval).

### R07 Encoded / hidden PowerShell (T1059.001)
**Logic:** a `4688` process creation for `powershell.exe` or `pwsh.exe` whose command line uses
`-e`/`-enc`/`-EncodedCommand` (any abbreviation), `FromBase64String`, or `-WindowStyle Hidden`.
**Requirement:** command-line auditing, which `scripts/setup-windows-vm.ps1` enables.
**False positives:** some management agents and installers. Allow-list them by parent process.

### R08 Scheduled task created (T1053.005)
**Logic:** a `4698` event, with `TaskName` parsed out of the event XML.
**Severity Low:** Windows and software updaters create tasks often. The rule is most useful when
correlated with R05, R06 or R07 on the same host.

### R09 Defender protection disabled (T1562.001)
**Logic:** Defender events `5001` (real-time protection off), `5010` and `5012` (scanning disabled).
**Note:** if Defender blocks an Atomic test outright, record that as a finding too.

### R10 Security log cleared (T1070.001)
**Logic:** any `1102`. Legitimate clears are rare and should always be explained.

### R11 ML anomalous sign-in (T1078)
**Logic:** rows in `SigninAnomaly_CL` where `IsAnomaly == true`, written by
`ml/score_and_ingest.py`. Each row includes `AnomalyScore`, plain-language `Reasons` and
`ModelVersion`.
**Response:** AR2 → `pb-contain-user` (with approval). See
[06-ml-anomaly-detection.md](06-ml-anomaly-detection.md).

---

## Validating a rule

1. Generate the behaviour (see [03-attack-plan.md](03-attack-plan.md)) and log it in
   `attacks/attack-log.csv`.
2. Wait for the rule's next run, or run its KQL by hand in Logs.
3. Confirm that the incident exists, the entities are mapped and the right automation rule ran.
4. Write the result up using `incident-reports/IR-TEMPLATE.md`.
