# ML anomaly detection (R11)

Rule-based detections catch known patterns. This pipeline looks for sign-ins that are simply
**unusual for the user** (a new country, a new device, odd hours, a burst of failures) and feeds
them back into Sentinel, where they become incidents like any other alert.

## Pipeline

```mermaid
flowchart LR
    S["SigninLogs<br/>(or synthetic data)"] --> F["features.py<br/>8 behavioural features"]
    F --> M["Isolation Forest<br/>train.py"]
    M --> SC["score_and_ingest.py<br/>score + explain"]
    SC -->|Logs Ingestion API| T[("SigninAnomaly_CL")]
    T --> R["R11 analytics rule"] --> I["Incident → AR2"]
```

| File | Role |
| --- | --- |
| `ml/generate_data.py` | 30 days of realistic sign-ins for 5 users plus 9 injected attack sign-ins (seed 42) |
| `ml/features.py` | One transform shared by training and scoring, so they can never drift apart |
| `ml/train.py` | Trains the Isolation Forest (`contamination=0.03`, `random_state=42`), evaluates it and writes `metrics.json` |
| `ml/score_and_ingest.py` | Scores sign-ins from `synthetic` data or real Entra `SigninLogs`, explains each anomaly and optionally ingests the results |

## Features

| Feature | Meaning |
| --- | --- |
| `hour`, `is_night`, `is_weekend` | When the sign-in happened |
| `country_new_for_user` | First time this user signed in from this country |
| `device_new_for_user` | First time this user used this device/browser |
| `failed_last_hour` | This user's failed sign-ins in the previous hour |
| `distinct_ips_today` | Distinct IPs this user has signed in from today |
| `is_failure` | Whether this sign-in failed |

The "new for user" flags only look at **earlier** sign-ins, so the model never sees the future.

## Explainability

An anomaly score on its own doesn't help an analyst much, so every flagged sign-in comes with
the reasons behind it:

```
2026-12-01T03:12  j.martin@novaretail.fr  RU  score=0.774  new country (RU); new device/browser; off-hours (3:00)
2026-12-02T00:40  s.moreau@novaretail.fr  NG  score=0.778  new country (NG); new device/browser; off-hours (0:00)
2026-12-01T02:11  l.bernard@novaretail.fr NL  score=0.755  off-hours (2:00); 5 failures in prior hour
```

These reasons are stored in the `Reasons` column of `SigninAnomaly_CL` and appear in the incident.

## Results (synthetic baseline)

| Metric | Value |
| --- | --- |
| Sign-ins scored | ~565 |
| Injected attack sign-ins | 9 |
| Flagged | 17 |
| **Recall** | **1.00** |
| Precision | 0.53 |
| F1 | 0.69 |

To reproduce: `cd ml && python train.py`. CI runs the same command on every push.

## Limitations and next steps

- **Cold start.** A user's first sign-in is always "new country, new device", so most false
  positives come from there. Next step: skip scoring until a user has at least N prior sign-ins.
- **Tiny tenant.** Five users is a very small baseline. On a real tenant, train per department or
  per user group.
- **Synthetic data.** The labels exist only for the synthetic set. On real `SigninLogs`, measure
  how well the model works by the share of R11 incidents that analysts confirm as true positives.
- **Ideas:** add ASN/ISP and impossible-travel speed as features, retrain weekly, and track model
  drift with `ModelVersion`.
