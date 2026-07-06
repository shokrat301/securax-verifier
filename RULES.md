# SecuraX Rule Catalog

SecuraX findings come from **deterministic rules**, not AI guesses. The same scan
always produces the same findings. This document lists every rule the engine can
emit so anyone can audit exactly how SecuraX reaches its conclusions.

- **Policy pack:** `home-v1` version `1.1`
- **Engine:** [`localAnalyzer.ts`](../localAnalyzer.ts) (runs entirely in your browser)
- **Scoring:** every report starts at 100 and subtracts per finding — High −20,
  Medium −10, Low −5 (Critical −30 if ever emitted). Score is clamped to 0–100.

Severity for the network rules is **context-aware**: a listener bound to
`localhost` only is scored lower than one reachable from a network.

## Network & attack surface

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `NET-RDP-3389` | High (Low if localhost-only) | Remote Desktop is listening on TCP 3389 |
| `NET-SMB-445` | High (Low if localhost-only) | SMB file sharing is listening on TCP 445, or SMB service/firewall evidence is present |
| `NET-SMB1-ENABLED` | High | The legacy SMBv1 protocol is enabled |
| `NET-SMB-PUBLIC-NETWORK` | Medium | SMB is listening while connected to a network marked Public |
| `NET-SMB-SIGNING-OFF` | Low | SMB signing is not required while SMB is in use |
| `NET-SSH-22` | Medium | SSH appears exposed (port 22 detected) |
| `NET-HTTP-80` | Medium | An HTTP service appears exposed (port 80 detected) |
| `SVC-RISKY-LEGACY` | Medium | A legacy/high-risk service is detected (Telnet, VNC, FTP) |

## Firewall

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `HOST-FW-DISABLED` | Medium | Firewall protection appears disabled or not enforced |
| `HOST-FW-INBOUND-ALLOW` | Medium | Firewall is enabled but its default inbound action is Allow |

## Malware protection

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `HOST-DEFENDER-WEAK` | High | Microsoft Defender antivirus or real-time protection appears disabled |
| `HOST-DEFENDER-SIGNATURES-STALE` | Medium | Defender is on but virus definitions are older than 7 days |
| `HOST-DEFENDER-PARTIAL` | Low | Defender is on but an advanced protection signal is unconfirmed |

## Account security

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `ACCT-LOCAL-ADMINS-HIGH` | High | 3 or more local administrator accounts are detected |
| `ACCT-LOCAL-ADMINS-MEDIUM` | Medium | Exactly 2 local administrator accounts are detected |

## Patch hygiene

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `HOST-UPDATES-STALE` | Low | Last update/check appears older than 30 days |
| `PATCH-PENDING-REBOOT` | Low | A pending reboot after updates is detected |

## Recovery readiness

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `RECOVERY-BITLOCKER-OFF` | Medium | Device encryption does not appear enabled |
| `RECOVERY-BITLOCKER-UNKNOWN` | Low | Device encryption status was not confirmed in scan evidence |
| `BOOT-SECUREBOOT-OFF` | Medium | Secure Boot appears disabled |
| `BOOT-SECUREBOOT-UNKNOWN` | Low | Secure Boot status was not confirmed in scan evidence |

## Scan evidence integrity

| Rule ID | Severity | Fires when |
| --- | --- | --- |
| `COLLECTOR-LISTENING-PORTS-UNAVAILABLE` | Medium | Listening-port evidence could not be read in the expected format |

## Security domain scores

Findings also reduce five domain scores (0–100), shown as the report's radar/bars:
**Attack Surface**, **Malware Resistance**, **Account Security**, **Patch Hygiene**,
and **Recovery Readiness**. Each domain starts high and subtracts a weighted amount
per related finding, so a single category of problems does not sink the whole score.

## What SecuraX does NOT do

- No credential-based checks, no password testing
- No vulnerability/CVE probing or exploitation
- No malware scanning or file access
- No packet capture or traffic inspection
- No privilege escalation — the collector is read-only

AI may rephrase a finding in plainer language on request, but **AI never decides
scan truth** — findings and scores come only from the rules above.
