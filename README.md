# Sentinel: Passive Website Configuration Assessment

Sentinel is a final-year project prototype for reviewing a limited set of publicly observable website configuration indicators. It uses Python, Flask, MySQL, HTML, CSS and JavaScript. It is not a penetration testing tool and its score is not an overall cybersecurity rating.

## Features

- User registration, sign-in and per-user target ownership.
- A permitted-target list and an authorisation confirmation before each assessment.
- Bounded HTTP GET checks for HTTPS/TLS, redirect behaviour, status code and six security response headers.
- No response-body storage, crawling, payloads, exploitation or authentication against assessed sites.
- Configurable, transparent rule weights and concern cutoffs in `config/rules.json`.
- Saved findings, recommendations, history, dashboard and comparison with the previous assessment.
- A printable assessment report and local HTTPS demo sites.
- Private or reserved IP destinations and redirects to a different hostname are blocked by default.

## Requirements

- Python 3 and pip
- MySQL Server (XAMPP's MySQL service can be used)
- Git, if cloning this repository

## Installation on Windows

1. Clone or download the project and open its folder in PowerShell or VS Code.
2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use a Command Prompt terminal and run `.venv\Scripts\activate.bat`, or allow scripts for the current PowerShell user according to your school's device policy.

3. Install the Python packages:

   ```powershell
   python -m pip install -r requirements.txt
   ```

4. Create your local settings file:

   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```

5. Start MySQL in XAMPP Control Panel. Set `DB_USER` and `DB_PASSWORD` in `.env` to match your MySQL account. By default, the app creates the database named by `DB_NAME` and its tables at startup, so a separate database setup is not normally needed. The account must have permission to create the database and tables. If it cannot create databases, create `DB_NAME` in phpMyAdmin and grant the account table-creation permission first.

6. Replace `SECRET_KEY` with a long random value. Keep `.env` private and do not commit it. Debug mode is off in the example configuration.

7. Start the application:

   ```powershell
   python app.py
   ```

8. Open `http://127.0.0.1:5000` in a browser and register an account.

## Configuration

All local settings are read from `.env`; `.env.example` documents the available variables. The most important are:

- `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`: MySQL connection and database settings.
- `SECRET_KEY`: Flask session signing secret; replace the example value.
- `FLASK_DEBUG`: use `false` outside local debugging.
- `ALLOW_PRIVATE_TARGETS`: leave `false` except when using the local demo sites that you control.
- `MAIL_SERVER`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_USE_TLS`, `MAIL_USE_SSL`, `MAIL_DEFAULT_SENDER`: optional SMTP settings for password-reset codes. For Gmail, use an app password and TLS on port 587 (`MAIL_USE_TLS=true`, `MAIL_USE_SSL=false`). Never commit real credentials.

## Local demonstration sites

The project includes two loopback-only HTTPS demo sites with the configured response headers. On its first start, `demo_targets.py` generates a disposable local certificate authority and server certificate under `demo_certs/`. The generated keys and certificates are ignored by Git and must not be used for a public website. The scanner trusts the generated demo CA only for loopback addresses; it does not disable normal certificate verification for public sites. A browser may show a warning when opening the demo page directly because the test CA is not installed in Windows.

1. In `.env`, temporarily set `ALLOW_PRIVATE_TARGETS=true` and restart the Sentinel application.
2. In a second PowerShell window, open the project folder, activate `.venv`, and run:

   ```powershell
   python demo_targets.py
   ```

3. In Sentinel, add and assess either or both targets:

   ```text
   http://127.0.0.1:5100/site-one
   https://127.0.0.1:5443/site-two
   ```

   The first site redirects HTTP to HTTPS; the second starts on HTTPS. Each should pass all checks applicable to that starting scheme, show a 100% applicable-check pass rate and a 0/100 configuration-concern score. One redirect rule is inapplicable on each scan because it begins with a different scheme.

4. Stop the demo server with `Ctrl+C`, then set `ALLOW_PRIVATE_TARGETS=false` and restart Sentinel.

## Database schema

`database.py` contains the MySQL DDL and creates the database tables at application startup. It also checks for two columns added during development and adds them to an existing database when missing. The application data includes users, password-reset OTPs, permitted targets, assessments and findings.

## Scoring

`config/rules.json` defines the checks, weights and Low/Medium/High cutoffs. Failed applicable checks add their configured weights, up to 100. A lower score means fewer weighted configuration concerns were observed. The report separately shows the percentage of applicable checks that passed. These values describe only this prototype's configured checks and do not measure overall website security. The numeric weights are provisional and should be reviewed with the project supervisor.

## Scope and limitations

- Only HTTP and HTTPS URLs are accepted. Redirects are followed only when they remain on the registered hostname, with a maximum of six requests per assessment.
- For HTTPS targets the system checks HTTPS and TLS. HTTP-to-HTTPS enforcement is assessed only when the observed HTTP redirect path reaches HTTPS; it does not make an extra scheme-probing request.
- A certificate validation failure is not bypassed.
- The tool does not crawl, read or store response bodies, submit forms, authenticate to target sites, inject payloads, exploit vulnerabilities, brute-force or enumerate endpoints.
- Assess only websites you own or have explicit permission to assess.

## Project structure

```text
app.py                 Flask routes and user workflow
database.py            MySQL connection and first-run schema
config.py              Environment-based application settings
config/rules.json      Scoring weights, checks and cutoffs
scanner.py             URL validation and bounded passive requests
scoring.py             Transparent rule application
mail_service.py        SMTP delivery for password-reset codes
demo_targets.py        Two local HTTPS practice sites
demo_targets.py        Two local HTTPS practice sites and certificate generation
demo_certs/            Generated local-only demo certificates (ignored by Git)
requirements.txt       Python dependencies
templates/             HTML pages
static/                 CSS assets
.env.example            Safe configuration template
```
