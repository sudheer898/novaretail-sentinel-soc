"""Entra ID password-spray *simulation* for R04 validation (lab tenant only).

SCOPE: run only against your own NovaRetail test tenant and its five test users.
It deliberately sends ONE wrong password per user so sign-in logs show failures
(ResultType 50126) without locking anyone out. It does not try to guess or crack
anything - there is one fixed wrong string - so it cannot "succeed". Its only
purpose is to generate the failed-sign-in telemetry rule R04 looks for.

Usage:
    python entra-spray-sim.py --tenant <tenant-id> --client <app-id> \
        --users j.martin@novaretail.fr a.dubois@novaretail.fr ...
"""
from __future__ import annotations

import argparse
import time
import requests

WRONG_PASSWORD = "ThisIsDeliberatelyWrong!0000"  # fixed, never a real secret


def attempt(tenant: str, client_id: str, upn: str) -> str:
    """One ROPC sign-in attempt with a known-wrong password. Returns the Entra error code."""
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    data = {
        "grant_type": "password",
        "client_id": client_id,
        "scope": "openid",
        "username": upn,
        "password": WRONG_PASSWORD,
    }
    r = requests.post(url, data=data, timeout=15)
    try:
        body = r.json()
    except ValueError:
        return f"HTTP {r.status_code}"
    # AADSTS50126 = invalid username or password -> exactly the signal R04 counts.
    return body.get("error_codes", [body.get("error", "unknown")])[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--client", required=True, help="App registration (public client, ROPC enabled) in the lab tenant.")
    ap.add_argument("--users", nargs="+", required=True)
    ap.add_argument("--delay", type=float, default=2.0)
    args = ap.parse_args()

    print(f"Spraying one wrong password across {len(args.users)} test users...")
    for upn in args.users:
        code = attempt(args.tenant, args.client, upn)
        print(f"  {upn:32s} -> {code}")
        time.sleep(args.delay)
    print("Done. Expect R04 to raise an incident within one query cycle (~30 min).")


if __name__ == "__main__":
    main()
