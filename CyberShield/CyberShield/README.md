# CyberShield

Official assignment (unchanged): Time-Series Energy Load Profiling & Peak-Demand
Forecasting Platform. CyberShield applies its objectives to synthetic security events.

| Official objective | Here |
|---|---|
| Ingest and validate readings | generator, CSV validation |
| Baseline, peak ratios, daily profiles | time-of-day baseline, severity ratio |
| Surges and inefficiencies | rules, z-score, Isolation Forest (includes off-hours logins) |
| Local short-term forecast | moving average, smoothing, ARIMA |
| SNS alerts near thresholds | incident and forecast alerts |
| Error metrics, recommendations | Forecast and Reports pages |

## Run on Windows (Python 3.11 or 3.12, VS Code)
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    streamlit run dashboard/app.py
If activation is blocked: `Set-ExecutionPolicy -Scope Process RemoteSigned`.
Test: `python -m unittest`. Sample upload: data/sample_events.csv.

## Settings
config/settings.json: thresholds, event_rate, refresh_seconds, failures_per_source.

## Datasets and Windows logs
Upload CSV > Analysis mode. CICIDS2017, CSE-CIC-IDS2018 and UNSW-NB15 need a
timestamp and byte columns (only network traffic is analysed; first 200,000 rows).
Feature-only releases without timestamps cannot be used.
Windows: run `python collectors/windows_logs.py` as Administrator, then upload
data/windows_events.csv. Account, process and admin events are collected.

## AWS
1. AWS CloudShell: `python3 setup_aws.py you@example.com`, then confirm the email.
2. Copy .env.example to .env, set USE_AWS=1, BUCKET, TOPIC_ARN, region.
3. On a PC use `aws configure`. On EC2 attach a role with iam_policy.json (no keys).
4. EC2 (Ubuntu): `sudo apt update && sudo apt install -y python3-venv unzip`, create the
   venv, install requirements, then
   `streamlit run dashboard/app.py --server.address 127.0.0.1 --server.headless true`
5. From your PC: `ssh -i key.pem -L 8501:127.0.0.1:8501 ubuntu@EC2_IP`
Stop or delete resources after the demo; they can cost money.

## Limitations
Synthetic data; no login page; no Sysmon; no detection rules for process or admin events. A detection is not proof of an attack. Live history resets on reload;
incidents persist in data/cybershield.db (summaries and incidents also go to DynamoDB).
