"""Score recent sign-ins and push anomalies into Sentinel's SigninAnomaly_CL table.

Two modes:
  --source synthetic   score the generated dataset (works offline, for the demo)
  --source entra       pull the last N days of SigninLogs from the workspace via
                       the Azure Monitor Query API (needs azure-identity + a login)

Anomalies are sent through the Logs Ingestion API to the DCR/stream created by
infra/main.bicep. Credentials come from DefaultAzureCredential (az login, a
managed identity, or environment variables) - nothing is hard-coded.

Env vars (from the main.bicep outputs):
  DCE_ENDPOINT   mlIngestionEndpoint
  DCR_IMMUTABLE  mlDcrImmutableId
  DCR_STREAM     mlStreamName            (default Custom-SigninAnomaly)
  WORKSPACE_ID   workspaceCustomerId     (entra mode only)
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import timedelta

import joblib
import pandas as pd

import features as F


def load_signins(source: str, days: int) -> pd.DataFrame:
    if source == "synthetic":
        import generate_data
        return generate_data.generate(days=days)
    if source == "entra":
        # Imported lazily so the synthetic/demo path needs no Azure SDK.
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient, LogsQueryStatus

        workspace_id = os.environ["WORKSPACE_ID"]
        client = LogsQueryClient(DefaultAzureCredential())
        query = """
        SigninLogs
        | project SigninTime = TimeGenerated, UserPrincipalName, IPAddress,
            Country = tostring(LocationDetails.countryOrRegion),
            DeviceDetail = strcat(tostring(DeviceDetail.operatingSystem), ' - ', tostring(DeviceDetail.browser)),
            AppDisplayName, ResultType = toint(ResultType)
        """
        resp = client.query_workspace(workspace_id, query, timespan=timedelta(days=days))
        if resp.status != LogsQueryStatus.SUCCESS:
            raise RuntimeError(f"Query failed: {resp}")
        table = resp.tables[0]
        return pd.DataFrame(data=table.rows, columns=table.columns)
    raise ValueError(source)


def score(df: pd.DataFrame, model_path: str) -> pd.DataFrame:
    bundle = joblib.load(model_path)
    model, version = bundle["model"], bundle["version"]
    feats = F.build_features(df)
    X = F.feature_matrix(feats)
    # score_samples: higher = more normal. Flip so higher = more anomalous, 0..1-ish.
    raw = model.score_samples(X)
    feats["AnomalyScore"] = (-raw).round(4)
    feats["IsAnomaly"] = (model.predict(X) == -1)
    feats["Reasons"] = feats.apply(F.explain_row, axis=1)
    feats["ModelVersion"] = version
    return feats


def to_rows(scored: pd.DataFrame) -> list[dict]:
    anomalies = scored[scored["IsAnomaly"]]
    rows = []
    for _, r in anomalies.iterrows():
        rows.append(
            dict(
                SigninTime=pd.to_datetime(r["SigninTime"]).isoformat(),
                UserPrincipalName=r["UserPrincipalName"],
                IPAddress=r["IPAddress"],
                Country=r["Country"],
                AppDisplayName=r["AppDisplayName"],
                AnomalyScore=float(r["AnomalyScore"]),
                IsAnomaly=bool(r["IsAnomaly"]),
                Reasons=r["Reasons"],
                ModelVersion=r["ModelVersion"],
            )
        )
    return rows


def ingest(rows: list[dict]) -> None:
    from azure.identity import DefaultAzureCredential
    from azure.monitor.ingestion import LogsIngestionClient

    endpoint = os.environ["DCE_ENDPOINT"]
    rule_id = os.environ["DCR_IMMUTABLE"]
    stream = os.environ.get("DCR_STREAM", "Custom-SigninAnomaly")
    client = LogsIngestionClient(endpoint, credential=DefaultAzureCredential())
    client.upload(rule_id=rule_id, stream_name=stream, logs=rows)
    print(f"Ingested {len(rows)} anomaly rows into {stream}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["synthetic", "entra"], default="synthetic")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--model", default="model.joblib")
    ap.add_argument("--ingest", action="store_true", help="Send anomalies to Sentinel (needs Azure login + env vars).")
    ap.add_argument("--out", default="anomalies.json")
    args = ap.parse_args()

    df = load_signins(args.source, args.days)
    scored = score(df, args.model)
    rows = to_rows(scored)
    with open(args.out, "w") as fh:
        json.dump(rows, fh, indent=2)
    print(f"Scored {len(scored)} sign-ins; {len(rows)} anomalies written to {args.out}")
    for r in rows:
        print(f"  {r['SigninTime']}  {r['UserPrincipalName']:30s} {r['Country']:3s} score={r['AnomalyScore']:.3f}  {r['Reasons']}")

    if args.ingest:
        ingest(rows)
    else:
        print("\n(dry run - pass --ingest with Azure login and env vars to push into Sentinel)")


if __name__ == "__main__":
    main()
