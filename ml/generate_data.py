"""Generate a realistic baseline of NovaRetail sign-ins plus a few injected anomalies.

Five test users mostly sign in from France on weekday working hours from one or
two usual devices. We then inject clearly abnormal sign-ins (off-hours, foreign
country, new device, bursts of failures) and LABEL them so the model can be
evaluated honestly. Real Entra ID logs would replace this in production; a
synthetic baseline is normal for a lab and is called out in the README.
"""
from __future__ import annotations

import argparse
import numpy as np
import pandas as pd

USERS = [
    "j.martin@novaretail.fr",
    "a.dubois@novaretail.fr",
    "l.bernard@novaretail.fr",
    "c.petit@novaretail.fr",
    "s.moreau@novaretail.fr",
]
USUAL_COUNTRY = "FR"
USUAL_DEVICES = ["Windows 11 - Edge", "Windows 11 - Chrome"]
USUAL_IPS = {u: f"88.120.{10 + i}.{20 + i}" for i, u in enumerate(USERS)}
APPS = ["Microsoft 365", "Salesforce", "Azure Portal"]


def _normal_signins(rng: np.random.Generator, days: int, start: pd.Timestamp) -> list[dict]:
    rows = []
    for d in range(days):
        day = start + pd.Timedelta(days=d)
        if day.dayofweek >= 5:  # weekend: light, occasional activity
            active = rng.choice(USERS, size=rng.integers(0, 2), replace=False)
        else:
            active = USERS
        for u in active:
            n = int(rng.integers(3, 8))
            for _ in range(n):
                hour = int(np.clip(rng.normal(13, 2.5), 7, 19))
                minute = int(rng.integers(0, 60))
                ts = day.replace(hour=hour, minute=minute)
                # occasional benign typo -> one failure then success
                result = 0 if rng.random() > 0.05 else 50126
                rows.append(
                    dict(
                        SigninTime=ts,
                        UserPrincipalName=u,
                        IPAddress=USUAL_IPS[u],
                        Country=USUAL_COUNTRY,
                        DeviceDetail=rng.choice(USUAL_DEVICES),
                        AppDisplayName=rng.choice(APPS),
                        ResultType=result,
                        label=0,
                    )
                )
    return rows


def _anomalies(start: pd.Timestamp, days: int) -> list[dict]:
    base = start + pd.Timedelta(days=days - 3)
    return [
        # 1. 3am login from Russia, new device -> classic account takeover
        dict(SigninTime=base.replace(hour=3, minute=12), UserPrincipalName="j.martin@novaretail.fr",
             IPAddress="45.137.21.9", Country="RU", DeviceDetail="Linux - curl",
             AppDisplayName="Azure Portal", ResultType=0, label=1),
        # 2. Impossible travel: US sign-in minutes after a FR one
        dict(SigninTime=base.replace(hour=14, minute=5), UserPrincipalName="a.dubois@novaretail.fr",
             IPAddress="12.34.56.78", Country="US", DeviceDetail="Mac - Safari",
             AppDisplayName="Salesforce", ResultType=0, label=1),
        # 3. Burst of failures (spray victim) then success, new country
        *[dict(SigninTime=base.replace(hour=2, minute=m), UserPrincipalName="l.bernard@novaretail.fr",
               IPAddress="193.27.14.3", Country="NL", DeviceDetail="Windows - python-requests",
               AppDisplayName="Microsoft 365", ResultType=50126, label=1) for m in range(0, 10, 2)],
        dict(SigninTime=base.replace(hour=2, minute=11), UserPrincipalName="l.bernard@novaretail.fr",
             IPAddress="193.27.14.3", Country="NL", DeviceDetail="Windows - python-requests",
             AppDisplayName="Microsoft 365", ResultType=0, label=1),
        # 4. Weekend midnight admin login from new device
        dict(SigninTime=(base + pd.Timedelta(days=1)).replace(hour=0, minute=40),
             UserPrincipalName="s.moreau@novaretail.fr", IPAddress="102.89.33.1", Country="NG",
             DeviceDetail="Android - unknown", AppDisplayName="Azure Portal", ResultType=0, label=1),
    ]


def generate(days: int = 30, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    start = pd.Timestamp.now("UTC").tz_localize(None).normalize() - pd.Timedelta(days=days)
    rows = _normal_signins(rng, days, start) + _anomalies(start, days)
    df = pd.DataFrame(rows).sort_values("SigninTime").reset_index(drop=True)
    return df


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--out", default="signins.csv")
    args = ap.parse_args()
    df = generate(days=args.days)
    df.to_csv(args.out, index=False)
    print(f"Wrote {len(df)} sign-ins ({int(df.label.sum())} labelled anomalies) to {args.out}")
