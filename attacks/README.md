# Attack simulation / detection validation

**Scope and ethics.** Every command here runs against the NovaRetail lab VMs and
test tenant that *you own*. Running these against any other system is out of
scope and, in most places, illegal. Keep the lab isolated and tear it down when
you are finished.

The goal is not "attacking" — it is proving each analytics rule fires on the
event it was written for. Keep `attack-log.csv` as your ground truth; every
incident report cross-references it.

## Endpoint techniques (R05–R10) — automated

Run on `vm-nova-win01`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-attacks.ps1
```

This drives [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam)
(an open-source detection-testing framework), runs each technique's built-in
test, logs it, then runs the built-in cleanup.

## Network + identity techniques (R01–R04) — manual, documented

These four are validated by hand so you understand the telemetry.

| Rule | Technique | How it is validated in the lab |
| --- | --- | --- |
| R01 | RDP brute force (T1110.001) | Leave 3389 open to the internet for a day; real opportunistic scanners generate 4625 events. Optionally, from the lab Kali box, point a standard tool (e.g. `hydra`) at the Windows VM's RDP with a tiny wordlist to generate a controlled burst. |
| R03 | SSH brute force (T1110.001) | Same, against the Ubuntu VM's SSH (port 22). Real internet traffic alone usually triggers this within hours. |
| R02 | Brute force → success (T1110+T1078) | After a burst of failures, log in once with the correct test-account password from the same source. |
| R04 | Entra ID password spray (T1110.003) | From `scripts/entra-spray-sim.py`, try one deliberately wrong password across the five test users. This produces 50126 results without locking anyone out. |

**Guidance for the honeypot approach:** opening RDP/SSH to the internet to collect
*real* brute-force data is the most authentic part of the lab and a great talking
point — but close the ports again after a day or two, and never reuse a real
password on these VMs.

See `../docs/03-attack-plan.md` for the full table of expected evidence per
technique and the 15-minute spacing rule that keeps incidents separable.
