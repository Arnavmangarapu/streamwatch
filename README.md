# StreamWatch - Real-Time Database Monitoring

StreamWatch is a full-stack observability platform for monitoring MongoDB-backed applications. It combines Prometheus, Grafana, FastAPI, and AI-assisted querying to provide real-time database insights, application metrics, and natural-language queries. The KMIT Artificial Intelligence Project School recorded project completion on 29 January 2026.

## Architecture

```text
React Frontend
      │
      ▼
FastAPI Backend
      │
 ├── MongoDB
 ├── Prometheus Client
 ├── Gemini API
 └── JWT Auth
      │
      ▼
Prometheus
      │
      ▼
Grafana
```

## Features

- ✓ JWT Authentication
- ✓ OTP Email Verification
- ✓ Password Reset
- ✓ RBAC
- ✓ Natural Language → MongoDB
- ✓ Query Validation
- ✓ Prometheus Metrics
- ✓ Embedded Grafana Dashboards
- ✓ Query History
- ✓ Admin Dashboard
- ✓ Live Sensor Data CRUD
- ✓ Dark Mode

## AI-Powered Analytics Flow

StreamWatch provides an advanced natural-language-to-database pipeline powered by Google Gemini. The architecture ensures user requests are parsed, translated, and executed securely:

1. **Natural Language:** The user submits a plain-English request.
2. **Gemini:** The request is processed by the AI model.
3. **Mongo Query:** The AI generates the corresponding MongoDB syntax.
4. **Validation:** The query passes through stringent security and schema checks.
5. **Execution:** The validated query runs against the unstructured NoSQL database.
6. **History:** The transaction and outcome are logged for review.
7. **Frontend:** The data is returned and visualized for the user.

## Security

Database integrity and query safety are strictly enforced to prevent malicious or accidental destructive operations. The application implements:

- **Blocked Operators:** Restricts dangerous commands like `$drop`, `$delete`, or `$out`.
- **Regex Detection:** Scans for and blocks potentially malicious injection patterns.
- **Validation:** Ensures generated queries match expected schemas and structures.
- **Whitelist:** Limits querying exclusively to approved collections and fields.
- **Pipeline Validation:** Verifies that MongoDB aggregation pipelines are entirely read-only.

## Monitoring Tools: Role & Architecture

This project implements modern observability tools within a live web application environment.

### 1. Prometheus (The Data Collector)

- **How it works:** Prometheus is a time-series database that actively "pulls" (scrapes) metrics from an application's `/metrics` endpoint at regular intervals.
    
- **Its role here:** Our FastAPI backend utilizes the `prometheus_client` library to expose metrics such as application operations, AI query outcomes and duration, and request/response sizes. Prometheus continuously scrapes these numbers and stores them efficiently over time.

### 2. Grafana (The Visualizer)

- **How it works:** Grafana connects to various data sources (like Prometheus) and translates raw metric data into beautiful, human-readable charts, graphs, and alerts.
    
- **Its role here:** Grafana connects directly to our local Prometheus instance to render visual dashboards of our MongoDB traffic and application health. The StreamWatch frontend then embeds these dashboards directly into the **System Vitals** page for easy administrative access.

## Quick Start

### Prerequisites

- Node.js 18+ for the Vite 5 frontend
- Python 3.10+
- MongoDB (Local or Atlas)
- Prometheus & Grafana (Local Installations)

### 1. Application Setup

**Start MongoDB (if running locally):**

```bash
mkdir -p .mongodb_data
mongod --dbpath .mongodb_data --port 27017
```

**Start the Backend:**

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --port 5000
```

**Start the Frontend:**

```bash
cd frontend
npm install
npm run dev
```

### 2. Monitoring Setup (Prometheus & Grafana)

**Start Prometheus:**

From the repository root, use the included configuration to scrape the FastAPI backend.

```bash
# Run Prometheus locally with your config
prometheus --config.file=monitoring/prometheus.yml
```

**Start Grafana:**

```bash
# Start the Grafana server (usually runs on port 3000)
sudo systemctl start grafana-server
```

_Once Grafana is running:_

1. Navigate to `http://localhost:3000`.    
2. Add Prometheus as a Data Source (URL: `http://localhost:9090`).
3. Import or create your dashboards to visualize the backend metrics!

## Tech Stack

- **Frontend**: React, Vite, Tailwind CSS (Light & Dark Mode)
- **Backend**: Python, FastAPI, Prometheus Client
- **Database**: MongoDB (Motor/PyMongo)
- **Monitoring**: Prometheus, Grafana
- **AI**: Google Gemini API

## Monitoring design and dashboard migration

The original prototype used `streamwatch_ai_query_log` labels for full questions,
queries, results and user identities. Those values create unbounded time-series
cardinality; truncating strings does not bound the number of distinct values.
Query context now stays in application history. The Prometheus endpoint exposes
aggregate measurements with bounded label sets:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `streamwatch_queries_total` | `query_type` | Instrumented application operations started |
| `streamwatch_ai_queries_total` | `status` | AI requests completed as `success`, `blocked`, `client_error`, or `error` |
| `streamwatch_ai_query_duration_seconds` | `status` | Time in the AI handler, including history persistence |
| `packet_size_bytes` | `direction` | Request/response size distributions |

The existing per-user history and statistics remain in the application. Do not
put request IDs or query contents back into metric labels. For individual query
inspection, use the application's history APIs. See the [Prometheus label
cardinality guidance](https://prometheus.io/docs/practices/naming/#labels).

Update any locally configured Grafana panels that refer to
`client_query_traffic`, `streamwatch_ai_query_log`, or per-user packet labels.
A compatible four-panel dashboard and datasource provisioning files are now
versioned under `monitoring/grafana/`. Existing dashboards created outside the
repository still need their queries updated. Useful aggregate queries include:

```promql
sum by (query_type) (rate(streamwatch_queries_total[5m]))
sum by (status) (rate(streamwatch_ai_queries_total[5m]))
histogram_quantile(0.95, sum by (le) (rate(streamwatch_ai_query_duration_seconds_bucket[5m])))
```

Successful AI requests persist history, record response size, and update the
application history before returning the JSON-safe response. A history write
failure returns an error rather than reporting a completed success. Expected
HTTP validation and quota statuses are preserved.

### Regression checks

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cd ..
python -m unittest discover -s tests -v
```

The tests call the real FastAPI application through an ASGI transport. MongoDB,
Gemini and user lookup are mocked; no database, model, email or monitoring
services are started. They cover successful find/aggregate queries, history and
response bookkeeping, both blocked paths, validation/quota/server errors, and
bounded metric series across different questions and users. A live MongoDB,
Gemini, Prometheus and Grafana check is still needed before deployment.


### Provision the included monitoring dashboard

The files under `monitoring/` configure local services on loopback:

- `prometheus.yml` scrapes the backend at `127.0.0.1:5000` every five seconds.
- `grafana/provisioning/datasources/prometheus.yml` points Grafana to Prometheus
  at `127.0.0.1:9090`.
- `grafana/dashboards/streamwatch.json` defines the `streamwatch` dashboard used
  by the frontend: application query traffic, mean packet size, backend process
  memory, and aggregate AI query outcomes.

Set `STREAMWATCH_DASHBOARD_PATH` to the absolute path of
`monitoring/grafana/dashboards` and point Grafana's provisioning path to
`monitoring/grafana/provisioning` when starting your local Grafana instance.
The frontend embeds this dashboard and follows the selected light/dark theme.
Query text and results are available in AI Analyst history, not metric labels.
Panels show real requests only; idle or unconfigured services may show no data.
Keep local-development services bound to loopback. Configure normal authentication
and deployment settings before making a service externally accessible.
