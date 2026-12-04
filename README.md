# CyberSentinel AI

CyberSentinel AI is a local Flask dashboard for investigating uploaded login records. It combines three explainable rolling-window rules with an optional Isolation Forest anomaly score. The initial model uses synthetic demonstration data. Alerts help prioritize review and cannot establish that an attack occurred.

## Run on Windows PowerShell

Use 64-bit Python 3.13. These commands create an isolated environment, install the dependencies, train the local model, and start the application. Activation is optional because the commands call the virtual environment’s interpreter directly.

~~~powershell
git clone https://github.com/RichaUpadhyay17/CyberSentinel-AI.git
Set-Location CyberSentinel-AI
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m scripts.train_model
& .\.venv\Scripts\python.exe app.py
~~~

Open [the local upload page](http://127.0.0.1:5000/). Download the suspicious sample from the upload page, choose the file, and select **Run analysis**. Open **View alerts** to inspect one event at a time, or download either CSV from the dashboard. **Analysis history** reopens previous runs. Press **Ctrl+C** in PowerShell to stop the server.

You can start Flask before training. The dashboard explains how to enable the missing model and runs the rules in the meantime. The training command generates the deterministic baseline automatically. To inspect or regenerate the training CSV on its own, run:

~~~powershell
& .\.venv\Scripts\python.exe -m scripts.generate_baseline
~~~

Runtime files are created in the ignored `instance/` folder. The dashboard and reports read from `analyses.sqlite3`. The training files are `synthetic_baseline.csv` and `isolation_forest.joblib`. The model artifact includes the trained estimator, feature names, parameters, dataset fingerprint and version, and the scikit-learn version. The app loads the artifact from its local model path and never accepts models through the upload form. Chart.js 4.5.1 is included locally with its MIT license, so the running app needs no internet access. [Chart.js integration documentation](https://www.chartjs.org/docs/latest/getting-started/integration).

## Accepted CSV format

~~~csv
timestamp,username,ip_address,status
2025-01-06T09:00:00Z,alice,192.0.2.11,success
2025-01-06 09:01:00,bob,2001:db8::3,failed
~~~

- Save as UTF-8, with or without a byte-order mark. The limit is 10 MiB (10,485,760 bytes) and 50,000 data records.
- Column names and status values are case-insensitive. Extra columns are permitted. Usernames are case-sensitive, with a maximum of 200 characters after trimming.
- Use an ISO 8601 date and time. Offset timestamps are converted to UTC, and timestamps without an offset are assumed to be UTC.
- The first line is the header. Each event keeps the physical starting line of its CSV record. The app rejects the entire upload on validation errors and reports source lines.

## Detection and scoring

| Rule | Default trigger |
| --- | --- |
| Repeated IP failures | The current event is a failure and is at least the fifth failed login from that IP in the rolling five-minute window. |
| Multiple usernames | The current event comes from an IP with at least five distinct usernames among attempts in that window. |
| Success after failures | The current event is a success and follows at least five failures for the same username and IP in the preceding window. |

The default rule window is inclusive at both ends. Events with equal timestamps are processed in physical CSV row order. The first two rules include the current event. The third considers only failures that precede the successful event in processing order. Thresholds and the rule window can be set independently for each upload. Alerts include the observed count and the first and most recent matching source rows.

The model uses a fixed five-minute window with four features: attempts per IP, failures per IP, distinct usernames per IP, and UTC login hour. Offline training and upload scoring call the same feature function. The dashboard stores the Isolation Forest decision function as an anomaly score. A lower score indicates more unusual activity relative to the baseline, and a score below zero triggers an ML flag. There is no measured accuracy for real traffic in this demonstration. [Isolation Forest API documentation](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).

The activity chart uses summarization buckets to keep the timeline readable. Detection always uses rolling windows. Rule and ML counts may overlap. The unique flagged count includes each flagged event once, which is also how the flagged CSV is generated.

## Architecture for your viva

1. **Flask receives the upload.** `sentinel/__init__.py` handles pages, CSRF checks, the upload, and reports.
2. **Pandas cleans and sorts the records.** `sentinel/ingest.py` checks the CSV, preserves source lines, and produces chronologically sorted UTC records.
3. **The detector reads in chronological order.** `sentinel/detection.py` keeps recent events for each IP in queues. As the clock moves, old events leave each queue. Counts drive the rules and form the model’s features. `sentinel/model.py` scores those features using the separate local artifact.
4. **SQLite stores the results.** `sentinel/storage.py` creates the tables on startup and saves the analysis, events, and reasons in a single transaction. The dashboard, results pages, history, and reports all read those stored rows.
5. **The browser displays the results.** The templates generate HTML, and `sentinel/static/` supplies CSS, upload progress feedback, and three Chart.js charts.

The application is single-user and binds to `127.0.0.1` with debug mode disabled. It analyzes CSV snapshots and leaves investigation and any subsequent actions to the user. Raw upload files are not retained. The application signs the local session with a random startup secret by default. You can optionally provide `SENTINEL_SECRET_KEY` through the process environment to preserve sessions across restarts. Forms, rendered CSV content, and CSV exports use CSRF protection, HTML escaping, and formula-prefix escaping respectively.

## Run tests

From the project folder:

~~~powershell
& .\.venv\Scripts\python.exe -m pytest -q
~~~

Tests use temporary databases and models. They cover invalid uploads, source rows, each rule, exact time boundaries, model training and scoring, stored alerts, pagination, formula protection, and the complete upload-to-report flow.
