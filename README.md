# Forensic Analyser Backend

Backend for the **Forensic Analyser**. It takes network and security evidence (Suricata EVE logs, Argus flows, PCAP captures, SIEM records), runs it through a forensic analysis pipeline, and produces **STIX 2.1** bundles of indicators, sightings and correlated attack traces. Results are stored in Elasticsearch and shown in Grafana dashboards, and Sigma detection rules are generated from the findings.

## Architecture

```
  REST API call ─┐                         ┌──► SIEM API (data acquisition)
                 ▼                         │
  Message queue ──► FastAPI backend ───────┼──► Elasticsearch ◄── Grafana (dashboards)
  (RabbitMQ)        (case pipeline)        │
                                           └──► SigmaGen service (Sigma rule generation)
```

| Service | Folder | Role |
|---|---|---|
| FastAPI backend | `backend_fastapi/` | Case management, analysis pipeline, integrations |
| Elasticsearch | `elasticsearch/` | Storage and search for logs and analysis results |
| Grafana | `grafana/` | Provisioned dashboards for analysts |
| SigmaGen | `sigmagen/` | Generates Sigma rules using an LLM with retrieval over MITRE ATT&CK and Sigma data (see [`sigmagen/README.md`](sigmagen/README.md)) |

Every investigation is a **case**: a folder with a `case_info.json` manifest. The pipeline runs these stages in order, each reading the previous stage's output:

```
Create case → Acquire data → Benign filter → DPI → Correlator → Sigma rules → STIX Builder → CTI
```

## Features

- **Case management**: create cases from an API call or a queue message, and rerun the pipeline or a single stage
- **Data acquisition**: from local sample data or a SIEM
- **Benign / attack filter**: a fine-tuned DistilBERT model removes benign traffic
- **Deep Packet Inspection**: tshark-based analysers for PCAPs (e.g. brute force, SQL injection, port scan)
- **Forensic correlator**: correlates alerts and flows into STIX 2.1 attack traces
- **STIX Builder**: STIX 2.1 objects from the Frigate logs, CySecBERT-based classification of STIX cyber observables, and one merged case bundle (with the correlator's attack traces)
- **Sigma rule generation**: rules generated per case and published to a queue / rules API
- **Visualisation**: per-case Grafana dashboards backed by Elasticsearch
- **CTI sharing**: the case bundle can be sent to an OpenCTI instance as one report

## Run locally

**Prerequisites:** Docker and Docker Compose, about 4 GB of free RAM. Optional: an NVIDIA GPU (models fall back to CPU).

```bash
cp backend_fastapi/.env.example backend_fastapi/.env   # fill in your values
docker compose up --build
```

| Service | URL |
|---|---|
| API docs (OpenAPI) | http://localhost:8000/docs |
| Elasticsearch | http://localhost:9200 |
| Grafana | http://localhost:3030 |

Create a Grafana service-account token, put it in `GRAFANA_TOKEN` in `.env`, and restart the backend container so it can create dashboards.

**Without Docker** (Python 3.11+ and `tshark` on `PATH`):

```bash
cd backend_fastapi
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app --reload --port 8000
```

**Try it:** create a test case and run the whole pipeline:

```bash
curl "http://localhost:8000/func/trigger_case?origin=test&source=manual"
```

Sample data and the benign-filter model are not included in the repository and must be placed in the data folders configured in `.env`.

## Deployed instance

The current deployment runs on the project's Kubernetes cluster:

| Page | URL |
|---|---|
| API docs (OpenAPI) | http://forensic-analyser.k8s.itrust6g.pdmfc.com/docs |
| Grafana dashboards | http://fa-grafana.k8s.itrust6g.pdmfc.com |

Grafana needs an account, and the API has no authentication of its own. To start a test case on the deployed instance:

```bash
curl "http://forensic-analyser.k8s.itrust6g.pdmfc.com/func/trigger_case?origin=test&source=manual"
```

## CI/CD

The pipeline is defined in `.gitlab-ci.yml` and has two stages:

1. **build**: builds the Docker images for the backend, Elasticsearch, Grafana and SigmaGen and pushes them to the container registry, tagged with the commit SHA.
2. **deploy**: creates the Kubernetes secrets from CI/CD variables and applies the manifests in `kubernetes-config-second/` with the new image tags.

All credentials (SIEM, RabbitMQ, OpenCTI, registry tokens) come from CI/CD variables and Kubernetes secrets, never from the repository. `docker-compose-prod.yml` provides a production-like stack without Kubernetes.

## Project structure

```
backend_fastapi/           FastAPI app: routers/ (endpoints) and utils/ (pipeline stages, integrations)
sigmagen/                  Sigma rule generation service
elasticsearch/             Elasticsearch image and config
grafana/                   Grafana image and provisioning
kubernetes-config-second/  Kubernetes manifests
scripts/                   Helper scripts
docker-compose.yml         Development stack
docker-compose-prod.yml    Production-like stack
```

## License

The backend is licensed under the GNU General Public License v3.0; see [`LICENSE`](LICENSE). SigmaGen is distributed under its own MIT license in [`sigmagen/LICENSE.md`](sigmagen/LICENSE.md).
