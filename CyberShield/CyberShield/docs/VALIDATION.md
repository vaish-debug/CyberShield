# Validation report (phase 1, 22 Dec 2026)

Implemented: synthetic events and 8 scenarios, CSV validation with reasons, dataset
adapters, baselines, rules + z-score + Isolation Forest, forecasting, incidents with
evidence IDs, simulated/SNS notifications, dashboard, AWS code.

Tested (Python 3.12, Linux, fresh virtual environment): 4 automated tests covering all
8 scenarios, normal-day flag count, invalid rows, deduplication, pages loading,
simulated notification, one parser format and Windows XML parsing.

Partial: 15-minute windows (no per-minute or 5-minute); no anomaly score display or
prediction intervals; no search by user/IP/ID; no PDF reports; adapters need manual
selection; flat module layout; AWS modules in one file; live event memory is limited.

Not done: Sysmon, architecture and data-flow diagrams, module teaching notes, viva Q&A,
team plan, AWS adapter mock tests, forecast horizon setting.

Not tested: real AWS or EC2, Windows, real public datasets, real Windows logs,
CSV upload through the browser.
