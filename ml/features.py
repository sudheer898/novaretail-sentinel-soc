"""Feature engineering for the sign-in anomaly model.

Turns raw sign-in records (same shape as Microsoft Entra ID SigninLogs, or the
synthetic generator) into a numeric feature matrix. Kept separate from training
and scoring so the exact same transform runs in both places.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "hour",
    "is_night",
    "is_weekend",
    "country_new_for_user",
    "device_new_for_user",
    "failed_last_hour",
    "distinct_ips_today",
    "is_failure",
]


def _history_flags(df: pd.DataFrame) -> pd.DataFrame:
    """For each sign-in, was this country / device new for the user at that point in time?

    Uses only rows strictly before the current one (expanding history), so the
    flag is honest: it never peeks at the future.
    """
    df = df.sort_values("SigninTime").reset_index(drop=True)
    country_new = np.zeros(len(df), dtype=int)
    device_new = np.zeros(len(df), dtype=int)
    seen_country: dict[str, set] = {}
    seen_device: dict[str, set] = {}
    for i, row in df.iterrows():
        upn = row["UserPrincipalName"]
        countries = seen_country.setdefault(upn, set())
        devices = seen_device.setdefault(upn, set())
        country_new[i] = 0 if row["Country"] in countries else 1
        device_new[i] = 0 if row["DeviceDetail"] in devices else 1
        countries.add(row["Country"])
        devices.add(row["DeviceDetail"])
    df["country_new_for_user"] = country_new
    df["device_new_for_user"] = device_new
    return df


def _rolling_counts(df: pd.DataFrame) -> pd.DataFrame:
    """Per-user failures in the previous hour and distinct IPs so far today."""
    df = df.sort_values("SigninTime").reset_index(drop=True)
    failed_last_hour = np.zeros(len(df), dtype=int)
    distinct_ips_today = np.zeros(len(df), dtype=int)
    for upn, g in df.groupby("UserPrincipalName"):
        idx = g.index.to_numpy()
        times = g["SigninTime"].to_numpy()
        is_fail = (g["ResultType"].to_numpy() != 0).astype(int)
        ips = g["IPAddress"].to_numpy()
        days = g["SigninTime"].dt.date.to_numpy()
        for pos, i in enumerate(idx):
            t = times[pos]
            window = (times >= t - np.timedelta64(1, "h")) & (times < t)
            failed_last_hour[i] = int(is_fail[window].sum())
            same_day = (days == days[pos]) & (times <= t)
            distinct_ips_today[i] = len(set(ips[same_day]))
    df["failed_last_hour"] = failed_last_hour
    df["distinct_ips_today"] = distinct_ips_today
    return df


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """Raw sign-ins -> dataframe with FEATURE_COLUMNS plus the original columns kept for context."""
    df = df.copy()
    df["SigninTime"] = pd.to_datetime(df["SigninTime"])
    df["hour"] = df["SigninTime"].dt.hour
    df["is_night"] = ((df["hour"] < 6) | (df["hour"] >= 22)).astype(int)
    df["is_weekend"] = (df["SigninTime"].dt.dayofweek >= 5).astype(int)
    df["is_failure"] = (df["ResultType"] != 0).astype(int)
    df = _history_flags(df)
    df = _rolling_counts(df)
    return df


def feature_matrix(df: pd.DataFrame) -> np.ndarray:
    return df[FEATURE_COLUMNS].to_numpy(dtype=float)


def explain_row(row: pd.Series) -> str:
    """Short human-readable reason string for an anomalous sign-in."""
    reasons = []
    if row["country_new_for_user"]:
        reasons.append(f"new country ({row['Country']})")
    if row["device_new_for_user"]:
        reasons.append("new device/browser")
    if row["is_night"]:
        reasons.append(f"off-hours ({int(row['hour'])}:00)")
    if row["failed_last_hour"] >= 3:
        reasons.append(f"{int(row['failed_last_hour'])} failures in prior hour")
    if row["distinct_ips_today"] >= 3:
        reasons.append(f"{int(row['distinct_ips_today'])} IPs today")
    return "; ".join(reasons) if reasons else "unusual combination of features"
