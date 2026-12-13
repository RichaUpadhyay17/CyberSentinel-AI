# CyberSentinel AI

CyberSentinel AI is a local Flask dashboard for investigating uploaded login records. It combines three explainable rolling-window rules with an optional Isolation Forest anomaly score. The initial model uses synthetic demonstration data. Alerts help prioritize review and cannot establish that an attack occurred.

## Run on Windows PowerShell

Use 64-bit Python 3.13. These commands create an isolated environment, install the dependencies, train the local model, and start the application. Activation is optional because the commands call the virtual environment’s interpreter directly.

~~~powershell
git clone https://github.com/RichaUpadhyay17/CyberSentinel-AI.git
Set-Location CyberSentinel-AI
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m scripts.migrate_database
& .\.venv\Scripts\python.exe -m scripts.train_model
& .\.venv\Scripts\python.exe app.py
~~~

Open [CyberSentinel AI](http://127.0.0.1:5000/) and sign in. For a fresh local installation, create an administrator using the command below. Public registration and password recovery use email and require the delivery settings in the Render section. Existing accounts created by older local versions can still sign in on loopback with their existing password.

On **Upload CSV**, choose a UTF-8 login log with the required columns and select **Run analysis**. **Analysis history** reopens your previous runs. Press **Ctrl+C** in PowerShell to stop the server.

### Upgrade an existing installation

Stop the server and keep the existing `instance` folder. Run these commands from the project folder using the existing virtual environment.

~~~powershell
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m scripts.migrate_database
& .\.venv\Scripts\python.exe app.py
~~~

The migration also runs at startup and can be run repeatedly. The first account registered after upgrading inherits the existing analyses and any saved detection settings. Register your account before giving anyone else access to the running app. Earlier rule snapshots are interpreted with all three rules enabled. Flagged events start as **New** until a status is recorded. Historical reports label an unrecorded training-data description as unavailable.

### Admin panel

Sign in on the [CyberSentinel AI login page](http://127.0.0.1:5000/login). Administrators go to `/admin/` and regular accounts go to the workspace. Admin sessions expire after eight hours and end on logout, role revocation or account deactivation. Deactivation also invalidates previous workspace sessions, including after reactivation.

To set up a local administrator, run the following command from the project folder. Replace `your_username` with the desired username. Enter the password twice at the hidden prompts. If the account already exists, the command updates its password, grants administrator access, activates the account, and ends its existing sessions. The account retains its analyses and settings.

~~~powershell
& .\.venv\Scripts\python.exe -m flask --app sentinel setup-admin your_username
~~~

To configure the database for a single administrator, run the following command and enter the password at the hidden prompts. It uses the requested account if it exists or renames the previous account in place. Other administrators become regular users and retain their data. The password update and role changes end the affected sessions. The account management page and administrator CLI commands enforce the single-administrator limit.

```powershell
& .\.venv\Scripts\python.exe -m flask --app sentinel set-sole-admin your_username --rename-from previous_username
```

To create the first administrator, run the following command from the project folder. Replace `your_username` with the desired username. Flask prompts for the password twice with input hidden.

~~~powershell
& .\.venv\Scripts\python.exe -m flask --app sentinel create-admin your_username
~~~

To promote an existing active account, use its current username or verified email address.

~~~powershell
& .\.venv\Scripts\python.exe -m flask --app sentinel grant-admin your_username
~~~

SQLite schema version 6 distinguishes accounts created locally from hosted accounts. The migration preserves existing accounts, roles, analyses and investigations. It invalidates outstanding verification and reset codes issued by the earlier local preview flow. The migration runs on startup and before administrator commands.

- **Dashboard** shows stored uploads, recent analyses and alerts, upload activity over 30 days, and disjoint counts for rules-only, ML-only, and overlapping detections. An accepted upload produces one analysis. A flagged event needs review before it can be confirmed as a threat.
- **Accounts** shows user details and analysis history and supports role and account-status changes. The last active administrator must remain active and retain the administrator role.
- **Analyses** and **Reports** support owner, date and detection filters, PDF preview and download, and the existing generated CSVs. New uploads retain the original CSV in SQLite and provide an administrator-only download. Earlier uploads support CSV export from the stored events. Confirmed deletion removes the original CSV if present, the analysis, its events, alerts and investigation history.
- **Alerts** filters by owner, original UTC event date, detection method and review status. The detector has no severity rating. Review status and notes are recorded separately from the original flags and scores.
- **Audit history** records account, alert review and deletion actions with their actor, target and UTC time. CLI actions appear under **CLI**. Entries exclude passwords, uploaded rows and investigation note text.

For an HTTPS deployment, set `SENTINEL_SECURE_COOKIE=1` before starting Flask and set `SENTINEL_SECRET_KEY` to a strong, private value shared by the application's worker processes. The default local server uses HTTP on loopback.

### Investigate and report

1. Open **Settings** to save the rolling-window length, thresholds and rule switches for future uploads. For a one-time change, expand **Configure detection rules** in the upload form and select **Use these settings for this upload**.
2. Open **Review alerts** to see new and in-progress investigations. Select a status badge to update an alert or add a note. Resolved alerts and false positives leave the review queue and remain available through the **Investigation status** filter. Detection totals include every originally flagged event, regardless of investigation status.
3. Select an IP or username in the results to open its timeline for that analysis. The totals summarize the selected IP or username. Search and filter the paginated timeline by login outcome, detection method, and investigation status.
4. Select **View preceding events** below a detection reason to see the earlier records in that reason's rolling window. The detected event is shown above the paginated UTC timeline.
5. Select **Download PDF** on the dashboard for the stored counts, settings, model details, charts, and flagged events with their current investigation statuses. The PDF shows Unicode code points for characters outside its embedded font. **All events CSV** and **Flagged CSV** retain the original text.

You can start Flask before training. The dashboard explains how to enable the missing model and runs the rules in the meantime. The training command generates the deterministic baseline automatically. To inspect or regenerate the training CSV on its own, run:

~~~powershell
& .\.venv\Scripts\python.exe -m scripts.generate_baseline
~~~

Runtime files default to the ignored `instance/` folder. `SENTINEL_RUNTIME_DIR` changes the directory for the app, migration, and training commands. The dashboard and reports read from `analyses.sqlite3`. The training files are `synthetic_baseline.csv` and `isolation_forest.joblib`. The model artifact includes the trained estimator, feature names, parameters, dataset fingerprint and version, and the scikit-learn version. The app loads the artifact from its local model path and never accepts models through the upload form. Chart.js 4.5.1 is included locally with its MIT license, so the running app needs no internet access. [Chart.js integration documentation](https://www.chartjs.org/docs/latest/getting-started/integration).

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

The rolling rule window is inclusive at both ends. Events with equal timestamps are processed in physical CSV row order. The first two rules include the current event. The third considers only failures that precede the successful event in processing order. Each analysis stores its effective settings. Alerts include the observed count and the first and most recent matching source rows.

The model uses a fixed five-minute window with four features: attempts per IP, failures per IP, distinct usernames per IP, and UTC login hour. Offline training and upload scoring call the same feature function. The dashboard stores the Isolation Forest decision function as an anomaly score. A lower score indicates more unusual activity relative to the baseline, and a score below zero triggers an ML flag. There is no measured accuracy for real traffic in this demonstration. [Isolation Forest API documentation](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).

The activity chart uses summarization buckets to keep the timeline readable. Detection always uses rolling windows. Rule and ML counts may overlap. The unique flagged count includes each flagged event once, which is also how the flagged CSV is generated.

## Architecture for your viva

1. **Flask receives the upload.** `sentinel/__init__.py` handles pages, CSRF checks, the upload, and reports.
2. **Pandas cleans and sorts the records.** `sentinel/ingest.py` checks the CSV, preserves source lines, and produces chronologically sorted UTC records.
3. **The detector reads in chronological order.** `sentinel/detection.py` keeps recent events for each IP in queues. As the clock moves, old events leave each queue. Counts drive the rules and form the model’s features. `sentinel/model.py` scores those features using the separate local artifact.
4. **The database stores the results.** `sentinel/storage.py` migrates the configured database on startup and saves the analysis, events, and reasons in a single transaction. It stores investigation updates separately as a history of status changes and notes. Local development uses SQLite. The persistent Render setup uses PostgreSQL.
5. **The browser and PDF display the results.** The templates render the dashboard and timelines. `sentinel/pdf_report.py` uses ReportLab to draw charts and paginate the flagged events. The dashboard and PDF use the same totals query.

The local server binds to `127.0.0.1` with debug mode disabled. SQLite stores hashed account passwords, and analyses, reports, investigation notes, and detection settings are scoped to each account. The application signs the local session with a random startup secret by default, so users log in again after restarting the server. Set `SENTINEL_SECRET_KEY` through the process environment to preserve sessions across restarts. Forms, rendered CSV content, and CSV exports use CSRF protection, HTML escaping, and formula-prefix escaping respectively.

## Deploy on Render

Connect this repository to a Python web service on Render. Use the `main` branch and repository root. Set the **Build Command** to `pip install -r requirements.txt` and the **Start Command** to the following.

```sh
python -m scripts.start_render
```

The start command migrates the configured database and trains a synthetic Isolation Forest model if its artifact is missing. It then runs Gunicorn with one worker bound to `0.0.0.0:$PORT`. Set the HTTP health check path to `/login`.

| Environment variable | Value |
| --- | --- |
| `PYTHON_VERSION` | `3.13.18` |
| `SENTINEL_DATABASE_URL` | Private PostgreSQL URL. Set this on Render Free to retain accounts, original CSVs and analysis history across restarts and redeploys. Render connections verify the server's TLS certificate. |
| `SENTINEL_SECRET_KEY` | A private, stable random value. Generate it locally with `python -c "import secrets; print(secrets.token_hex(32))"` and store it in Render's Environment settings. Keep the same value across deploys to keep sessions valid. |
| `SENTINEL_SECURE_COOKIE` | `1`. Render also enables secure cookies automatically. |
| `SENTINEL_RUNTIME_DIR` | Leave unset on Free. Set `/var/data` only if a persistent disk is already mounted there, or use the disk's actual mount path. |
| `SENTINEL_TRUSTED_HOSTS` | Optional comma-separated custom hostnames, such as `app.example.com`. Enter exact hostnames without schemes or ports. |
| `SENTINEL_BOOTSTRAP_ADMIN_USERNAME` | Your chosen username for first-admin setup. |
| `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` | A unique password of 12 to 128 characters, entered in Render's Environment settings. |
| `SENTINEL_RESEND_API_KEY` | Resend sending API key, stored in Render's Environment settings. Enables registration and password recovery when the sender is configured. |
| `SENTINEL_BREVO_API_KEY` | Brevo API key, stored in Render's Environment settings. When set, Brevo handles account email. |
| `SENTINEL_MAIL_FROM` | Verified sender email address for the configured provider. Use the bare email address. |
| `SENTINEL_PUBLIC_URL` | Optional HTTPS origin for email links. Defaults to the Render-provided service hostname. Set it when using a custom domain. |

Render supplies `RENDER`, `RENDER_EXTERNAL_HOSTNAME`, and `PORT`. The app trusts its assigned hostname, any configured custom hosts, and loopback. With a verified custom domain, include it in `SENTINEL_TRUSTED_HOSTS` so Render's HTTP health checks can use it. Debug stays disabled. See [Render's Flask deployment guide](https://render.com/docs/deploy-flask) and [health check documentation](https://render.com/docs/health-checks).

On the first deploy, set both bootstrap variables, then sign in at `/login` over HTTPS. Startup hashes the password and creates the account only when there is no administrator and the username is unused. If an administrator already exists, startup keeps the existing credentials. The bootstrap password is removed from the process environment before Gunicorn starts. Once you verify the login against persistent storage, remove both bootstrap variables from Render and deploy again. On a service with shell access, `python -m flask --app sentinel create-admin YOUR_USERNAME` also supports a hidden password prompt.

Both providers send over HTTPS, which works with Render Free's SMTP port restrictions. Account email is unavailable until the delivery settings are present. Existing users can still log in.

- **Brevo:** [Verify a sender](https://help.brevo.com/hc/en-us/articles/208836149-Create-a-new-sender-From-name-and-From-email), [create an API key](https://help.brevo.com/hc/en-us/articles/209467485-Create-and-manage-your-API-keys), and set `SENTINEL_BREVO_API_KEY` and `SENTINEL_MAIL_FROM`. Brevo can use its own sending domain for a verified Gmail sender. Users receive the website link and a separate one-time code. [Disable storing email previews](https://help.brevo.com/hc/en-us/articles/4415743225746-Configure-a-custom-retention-period-for-your-transactional-logs-and-email-previews) for account emails.
- **Resend:** [Verify your sending domain](https://resend.com/docs/dashboard/domains/introduction), leave click tracking disabled, and set `SENTINEL_RESEND_API_KEY` and `SENTINEL_MAIL_FROM`.

### Persistent storage on Render Free

1. Create a dedicated PostgreSQL database on [Neon Free](https://neon.com/pricing). Select **Connect** in the Neon project and copy the database URL with **Connection pooling** off.
2. If you have an existing CyberSentinel SQLite backup, import it before the first persistent deployment. Set `SENTINEL_DATABASE_URL` privately in your local shell and run this command with the backup path.

   ```powershell
   .\.venv\Scripts\python.exe -m scripts.migrate_database --sqlite-backup "C:\path\to\analyses.sqlite3"
   ```

   The import requires an unused PostgreSQL database. It copies accounts, original CSVs, analyses, investigations, settings and audit records. It leaves the SQLite backup intact. Users will need to sign in again and request fresh email codes. Keep SQLite backups private.

3. Set `SENTINEL_DATABASE_URL` in the existing Render service's **Environment** settings. Use the same stable `SENTINEL_SECRET_KEY` and email settings. Provide the first-admin variables for a fresh database before deploy.
4. Sign in, upload a synthetic CSV and record its analysis link. After a redeploy, sign in and confirm the saved analysis and its original CSV are still available.

Without a PostgreSQL URL, the app uses SQLite. Render Free clears local runtime files on idle shutdown, restart and redeploy. Save any available original CSVs before switching, and import an existing SQLite backup if you have one. If an old SQLite file has already disappeared, a redeploy cannot reconstruct its accounts or investigation records. The app can rebuild its model from the synthetic baseline at startup. PostgreSQL keeps account and analysis records independent of Render's filesystem, subject to the database provider's free-plan limits. [Render Free storage limits](https://render.com/docs/free#local-files-lost-on-redeploy) · [Neon connection guide](https://neon.com/docs/connect/connect-from-any-app).

## Run tests

From the project folder:

~~~powershell
& .\.venv\Scripts\python.exe -m pytest -q tests
~~~

Tests use temporary databases and models. They cover upload and CSV regression checks, settings validation and snapshots, exact rolling-window boundaries, migration of legacy records, investigation status and note persistence, analysis-scoped timelines, escaping, PDF pagination, and PDF totals against the dashboard.

To exercise SQLite import and persistence on PostgreSQL, set `SENTINEL_TEST_POSTGRES_URL` to an empty PostgreSQL database on localhost before running the tests. This integration test fills that database with synthetic accounts and uploads.
