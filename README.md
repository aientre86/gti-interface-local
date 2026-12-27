# Google Threat Intelligence (GTI) — Local Docker MCP Client & Threat Intel Workbench

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-111827)
![Docker](https://img.shields.io/badge/Docker-Local%20Container-2496ED?logo=docker&logoColor=white)
![Security](https://img.shields.io/badge/Keys-Strict%20BYOK-10B981)

A self-hosted, Dockerized **Threat Intelligence Workbench** powered by **FastAPI** and the official **Google Threat Intelligence (GTI) Model Context Protocol (MCP) Server** (`gti_mcp`).

Designed for SOC analysts, threat intelligence teams, and security engineers who want a **local, zero-persistence, Bring-Your-Own-Key (BYOK)** web interface for bulk IOC triage and MITRE ATT&CK threat actor profiling — all packaged into a single lightweight Docker container.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [System Architecture](#system-architecture)
  - [High-Level Component Diagram](#high-level-component-diagram)
  - [Bulk IOC Search Sequence Flow](#bulk-ioc-search-sequence-flow)
  - [Core Architectural Design Decisions](#core-architectural-design-decisions)
- [Quick Start (Local Docker)](#quick-start-local-docker)
  - [Option A: Docker Compose (Recommended)](#option-a-docker-compose-recommended)
  - [Option B: Plain Docker CLI](#option-b-plain-docker-cli)
  - [Optional: Enable Password Authentication](#optional-enable-password-authentication)
- [API Endpoints Reference](#api-endpoints-reference)
- [Project Structure](#project-structure)
- [Local Development & Testing](#local-development--testing)
- [Security & Privacy Model](#security--privacy-model)

---

## Key Capabilities

The single-page web dashboard (`gti-bulk-client/static/index.html`) integrates two operational threat intelligence workflows:

### 1. Bulk IOC Search (`gti_mcp` + AbuseIPDB)

<img width="2822" height="1446" alt="Bulk IOC Search2" src="https://github.com/user-attachments/assets/7a7abc55-2112-4254-8170-ae05a4701d39" />
<img width="2834" height="1444" alt="Bulk IOC Search1" src="https://github.com/user-attachments/assets/7048436c-cff9-4ad4-805b-b58176625565" />

- **Automatic Refanging & Classification**: Paste mixed raw text or drag-and-drop `.csv` / `.txt` files. Automatically refangs defanged indicators (`hxxps://`, `[.]`, `(.)`, `[:]`, `[dot]`), deduplicates, and classifies into **File Hashes (MD5/SHA-1/SHA-256)**, **Domains**, **IPv4/IPv6 Addresses**, and **URLs** (safely filtering bare filenames and skipping unsupported types).
- **Deterministic MCP Tool Dispatch**: Communicates directly with the bundled ![`gti_mcp` server](https://img.shields.io/badge/Keys-Strict%20BYOK-10B981) over standard MCP `stdio` transport with configurable concurrency (`1–20` workers).
- **Automated Attribution Fallback & Alias Resolution**: When top-level Mandiant threat actor or malware family fields are absent, automatically queries GTI entity relationships (`related_threat_actors`, `malware_families`) and resolves cross-vendor threat actor aliases (**Microsoft**, **Recorded Future**, **CrowdStrike**) with in-session deduplicated caching.
- **IP-Only AbuseIPDB Enrichment**: Concurrently enriches IP indicators via AbuseIPDB `/api/v2/check` with built-in rate limiting (`1.1s` interval) and automatic dual-key failover rotation (after 100 calls or HTTP `429`).
- **Live NDJSON Streaming & Export**: Streams results row-by-row to the UI, generates high-DPI in-memory PNG donut charts (**VirusTotal Tags Distribution** and **AbuseIPDB Web Offences Distribution**), and exports structured 24-column investigation CSVs.

### 2. Threat Actor Intelligence (MITRE ATT&CK & Profiles)

<img width="2804" height="1452" alt="Threat_actor_intel1" src="https://github.com/user-attachments/assets/15fec784-fcfa-4d4a-83c4-4f432715c905" />
<img width="2836" height="1476" alt="Threat_actor_intel2" src="https://github.com/user-attachments/assets/8f487aa4-80b2-46ef-a66c-29b728e75d64" />

- **MITRE ATT&CK Enterprise Matrix Heatmap**: Downloads and caches the official MITRE ATT&CK STIX 2.1 Enterprise bundle, maps GTI threat actor TTPs across all Enterprise tactics, and generates an interactive HTML matrix + technique frequency Excel workbook (`.xlsx`).
- **Automated Threat Actor Profiles**: Generates styled Excel profiles summarizing attribution, motivation, targeted industries, targeted regions/countries, and key tactics (`Initial Access`, `Exfiltration`, `Impact`).

---

## System Architecture

### High-Level Component Diagram

Everything runs inside a single non-root Docker container (`gti-mcp-local`). The FastAPI backend serves the static Tailwind CSS single-page app directly on port `8080` and spawns the local GTI MCP server as a child process over `stdio` JSON-RPC per bulk search session.

```mermaid
flowchart TB
    subgraph Browser["Client Browser (Zero-Persistence BYOK)"]
        UI["Single-Page Web UI<br/>(HTML + Tailwind + Vanilla JS)"]
        SS["sessionStorage<br/>(VT/GTI & AbuseIPDB Keys + Session Token)"]
        UI <--> SS
    end

    subgraph Container["Local Docker Container (python:3.12-slim · non-root appuser)"]
        API["FastAPI + Uvicorn Server<br/>(:8080 · app.py)"]
        AUTH["Auth & Rate Limiter<br/>(auth.py · PBKDF2 + HMAC + IP Window)"]
        PARSER["IOC Parser & Refanger<br/>(ioc_parser.py)"]
        MCP_CLIENT["Async MCP Client<br/>(mcp_client.py · asyncio.Semaphore)"]
        EXTRACTOR["Schema Extractor & Chart Renderer<br/>(extractor.py · abuseipdb.py · Matplotlib Agg)"]
        TA_RUNNER["Threat Actor & MITRE Engine<br/>(threat_actor_runner.py · OpenPyXL)"]
        MCP_SRV["GTI MCP Server Subprocess<br/>(mcp-security/server/gti · FastMCP)"]
        CACHE[("Docker Volume<br/>/app/.cache<br/>(MITRE STIX 2.1 JSON)")]

        API --> AUTH
        API --> PARSER
        API --> MCP_CLIENT
        API --> TA_RUNNER
        MCP_CLIENT <-- "MCP JSON-RPC over stdio" --> MCP_SRV
        MCP_CLIENT --> EXTRACTOR
        TA_RUNNER <--> CACHE
    end

    subgraph External["External Threat Intelligence APIs"]
        VT["Google Threat Intelligence /<br/>VirusTotal API v3"]
        ABUSE["AbuseIPDB API v2"]
        MITRE["MITRE ATT&CK STIX GitHub"]
    end

    UI <-- "HTTP / NDJSON Streaming" --> API
    MCP_SRV -- "vt-py HTTPS" --> VT
    MCP_CLIENT -- "aiohttp HTTPS<br/>(IPs only · Dual-Key Rotation)" --> ABUSE
    TA_RUNNER -- "HTTPS" --> VT
    TA_RUNNER -- "HTTPS" --> MITRE
```

### Bulk IOC Search Sequence Flow

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Browser UI
    participant API as FastAPI (/api/search/stream)
    participant Parser as IOC Parser
    participant Client as GTIBulkMCPClient
    participant MCP as GTI MCP Server (stdio)
    participant VT as VirusTotal / GTI API v3
    participant Abuse as AbuseIPDB API v2

    Analyst->>API: POST /api/search/stream (indicators + BYOK keys)
    API->>Parser: Refang, classify & deduplicate indicators
    Parser-->>API: ParsedIndicator[] (hash, domain, ip, url)
    API-->>Analyst: NDJSON event: "start" (counts by type)

    API->>Client: bulk_search(indicators, max_concurrency)
    Client->>MCP: Spawn subprocess (python -m gti_mcp.server) with per-request VT_APIKEY
    Client->>MCP: MCP initialize()

    par Concurrent Workers (bounded by asyncio.Semaphore)
        Client->>MCP: call_tool(get_file/domain/ip_address/url_report)
        MCP->>VT: HTTPS GET /api/v3/...
        VT-->>MCP: GTI Assessment + Detections + Attributes
        MCP-->>Client: JSON Tool Result

        opt Missing top-level Actors or Malware
            Client->>MCP: call_tool(get_entities_related_to_*)
            MCP->>VT: Fetch relationships (related_threat_actors / malware_families)
            VT-->>MCP: Related entities
            MCP-->>Client: Related entities
        end

        opt Threat Actors Found (Cached per Session)
            Client->>MCP: call_tool(search_threat_actors)
            MCP->>VT: Lookup cross-vendor aliases (Microsoft / Recorded Future / CrowdStrike)
            VT-->>MCP: Actor aliases
            MCP-->>Client: Actor aliases
        end
    and Parallel IP Enrichment (IP Indicators Only)
        Client->>Abuse: GET /api/v2/check (1.1s rate limit + 2-key failover)
        Abuse-->>Client: Confidence score, ISP, reports, web offences
    end

    loop As Each Indicator Completes
        Client-->>API: progress_callback(completed, total, record)
        API-->>Analyst: NDJSON event: "result" (live table row update)
    end

    API->>API: Build CSV + Render VT Tags & AbuseIPDB Offences PNG Donut Charts
    API-->>Analyst: NDJSON event: "complete" (records, CSV, base64 PNGs)
```

### Core Architectural Design Decisions

1. **Deterministic MCP Client (No LLM-in-the-Loop for Bulk Triage)**
   - Instead of routing hundreds of IOCs through an LLM agent (which introduces token cost, non-deterministic tool selection, and rate-limit bottlenecks), `GTIBulkMCPClient` uses the official `mcp` Python SDK (`ClientSession` + `stdio_client`) to invoke `gti_mcp` tools deterministically based on regex/type classification:

     | Indicator Type | Subtypes | Mapped `gti_mcp` Tool | Enrichment |
     | :--- | :--- | :--- | :--- |
     | `hash` | MD5, SHA-1, SHA-256 | `get_file_report` | GTI relationships + vendor aliases |
     | `domain` | FQDN | `get_domain_report` | GTI relationships + vendor aliases |
     | `ip` | IPv4, IPv6 | `get_ip_address_report` | GTI relationships + vendor aliases + **AbuseIPDB v2** |
     | `url` | HTTP, HTTPS, FTP | `get_url_report` | GTI relationships + vendor aliases |

2. **Strict Bring-Your-Own-Key (BYOK) Isolation**
   - No API keys are stored in `.env`, Docker images, or server memory across requests.
   - Keys are entered in the browser UI, held exclusively in `sessionStorage` (cleared when the tab closes), and passed per-request.
   - `GTIBulkMCPClient._build_env()` explicitly strips any inherited `VT_APIKEY` from `os.environ` and injects only the caller's key into the isolated `gti_mcp` subprocess environment.

3. **Streaming NDJSON with Keepalive Heartbeats**
   - Long-running bulk searches and MITRE ATT&CK profiling runs stream newline-delimited JSON (`application/x-ndjson`) via FastAPI `StreamingResponse` with `asyncio.Queue` and 15-second heartbeat events, keeping the UI responsive without WebSocket complexity.

4. **Lightweight Container Footprint**
   - Uses `python:3.12-slim` with `matplotlib` (`Agg` headless backend) for in-memory 300-DPI PNG donut chart generation.
   - Runs as a dedicated non-root user (`appuser`) with a built-in Docker `HEALTHCHECK` and a persistent Docker volume (`/app/.cache`) for the MITRE ATT&CK STIX JSON bundle.

5. **Zero-Database Optional Authentication**
   - Authentication is **disabled by default** for frictionless local single-user use.
   - If you share the container on a local team network, setting `AUTH_ADMIN_PASSWORD_HASH` and/or `AUTH_TEAM_PASSWORD_HASH` enables dual-role login (`Master Admin` / `Shared Team`) backed by **PBKDF2-SHA256** (310,000 iterations), **HMAC-SHA256** expiring stateless tokens, and an in-memory **sliding-window IP rate limiter** (5 failed attempts / 15-minute lockout).

---

## Quick Start (Local Docker)

### Prerequisites
- **Docker** (Docker Desktop, Rancher Desktop with `dockerd (moby)`, or Docker Engine with Compose)
- A **Google Threat Intelligence / VirusTotal API Key** (required for Bulk IOC Search & Threat Actor Intel)
- Optional: **AbuseIPDB API Key(s)** (for IP enrichment, up to 2 keys with automatic failover)

### Option A: Docker Compose (Recommended)

1. **Clone the repository**:
   ```bash
   git clone https://github.com/<your-username>/<your-repo-name>.git
   cd <your-repo-name>
   ```

2. **(Optional) Customize local settings**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` if you want to change `HOST_PORT` (default `8080`) or enable optional password authentication.

3. **Build and start the container**:
   ```bash
   docker compose up --build
   ```
   *(Or run detached with `docker compose up --build -d`.)*

4. **Open the dashboard**:
   Navigate to **[http://localhost:8080](http://localhost:8080)**, click **API Keys** in the top-right header, and enter your VirusTotal / GTI API key.

5. **Stop the container**:
   ```bash
   docker compose down
   ```

### Option B: Plain Docker CLI

```bash
# Build the image
docker build -t gti-mcp-local:latest .

# Run locally on port 8080
docker run --rm -p 8080:8080 --name gti-mcp-local gti-mcp-local:latest
```

Then open **[http://localhost:8080](http://localhost:8080)**.

### Optional: Enable Password Authentication

If deploying on a shared LAN or internal server, generate salted PBKDF2-SHA256 password hashes using the included helper:

```bash
docker compose run --rm gti-mcp-client python gti-bulk-client/generate_password_hash.py
```

Copy the output (`AUTH_ADMIN_PASSWORD_HASH`, `AUTH_TEAM_PASSWORD_HASH`, `AUTH_TOKEN_SECRET`, `AUTH_SESSION_TTL_HOURS`) into your `.env` file and restart:

```bash
docker compose up -d
```

---

## API Endpoints Reference

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Public | Serves the single-page Web UI dashboard |
| `GET` | `/api/auth/config` | Public | Returns whether auth is enabled and session TTL (used by Docker `HEALTHCHECK`) |
| `POST` | `/api/auth/login` | Public | Authenticates Master Admin or Shared Team password (rate-limited per IP) |
| `GET` | `/api/auth/verify` | Bearer | Validates active session token and returns role/expiry |
| `GET` | `/api/auth/admin/lockouts` | Admin | Lists active IP brute-force lockout entries |
| `POST` | `/api/auth/admin/clear-lockouts` | Admin | Clears all IP rate-limit lockouts |
| `POST` | `/api/auth/admin/hash-password` | Admin | Generates a new salted PBKDF2-SHA256 password hash |
| `GET` | `/api/status` | Bearer* | Verifies `gti_mcp` server availability and lists registered MCP tools |
| `POST` | `/api/parse` | Bearer* | Refangs, classifies, and summarizes IOCs from raw text or CSV |
| `POST` | `/api/upload-csv` | Bearer* | Parses an uploaded `.csv` / `.txt` / `.tsv` file |
| `POST` | `/api/search` | Bearer* | Executes bulk search and returns full JSON + CSV + base64 PNG donut charts |
| `POST` | `/api/search/stream` | Bearer* | Executes bulk search and streams progress + results as NDJSON |
| `POST` | `/api/export-csv` | Bearer* | Downloads structured 24-column investigation CSV |
| `POST` | `/api/export-abuseipdb-donut` | Bearer* | Downloads 300-DPI PNG donut chart of AbuseIPDB Web Offences |
| `POST` | `/api/export-vt-tags-donut` | Bearer* | Downloads 300-DPI PNG donut chart of VirusTotal Tags |
| `POST` | `/api/threat-actors/stream` | Bearer* | Streams MITRE ATT&CK Matrix & Threat Actor Profile generation (NDJSON) |
| `POST` | `/api/threat-actors/export-excel` | Bearer* | Downloads styled `.xlsx` reports (Profiles, Tactics, or MITRE Frequency) |

*\*Bearer token is only required when `AUTH_ADMIN_PASSWORD_HASH` or `AUTH_TEAM_PASSWORD_HASH` is configured.*

---

## Project Structure

```text
.
├── Dockerfile                        # Non-root python:3.12-slim container with HEALTHCHECK
├── docker-compose.yml                # One-command local Docker orchestration & STIX cache volume
├── .dockerignore                     # Excludes git, secrets, venvs, and local artifacts from build context
├── .env.example                      # Template for optional local port & auth configuration
├── requirements.txt                  # Unified Python dependencies (FastAPI, MCP SDK, vt-py, Matplotlib, OpenPyXL)
├── gti-bulk-client/
│   ├── app.py                        # FastAPI server, NDJSON streaming endpoints & static UI hosting
│   ├── mcp_client.py                 # Async MCP stdio client, concurrency semaphore & alias cache
│   ├── ioc_parser.py                 # Defang/refang engine, IOC classifier & smart CSV column detector
│   ├── extractor.py                  # GTI/VT schema normalization, CSV export & VT tags donut chart
│   ├── abuseipdb.py                  # Async AbuseIPDB v2 client with dual-key rotation & offences chart
│   ├── threat_actor_runner.py        # MITRE ATT&CK STIX 2.1 heatmap & Threat Actor Profile Excel engine
│   ├── auth.py                       # Zero-DB PBKDF2-SHA256 auth, HMAC tokens & IP rate limiter
│   ├── generate_password_hash.py     # Interactive CLI to generate salted password hashes
│   ├── sample_indicators.csv         # Sample mixed IOC dataset for quick testing
│   ├── static/
│   │   └── index.html                # Single-page dark-mode Web UI dashboard
│   └── tests/
│       └── test_bulk_client.py       # Pytest suite (parser, extractor, AbuseIPDB, auth & in-memory MCP tests)
└── mcp-security/
    └── server/
        └── gti/                      # Bundled Google Threat Intelligence FastMCP server (`gti_mcp`)
            └── gti_mcp/
                ├── server.py         # FastMCP server entrypoint (`stdio` transport)
                └── tools/            # GTI MCP tool definitions (files, netloc, urls, collections, intelligence)
```

---

## Local Development & Testing

### Running the Unit Test Suite

Run tests directly inside the Docker image (no local Python environment required):

```bash
docker run --rm gti-mcp-local:latest python -m pytest gti-bulk-client/tests/test_bulk_client.py -v
```

Or run locally in a Python 3.12 virtual environment:

```bash
pip install -r requirements.txt pytest
pytest gti-bulk-client/tests/test_bulk_client.py -v
```

---

## Security & Privacy Model

- **No Secrets Baked Into Images**: `.dockerignore` and the `Dockerfile` build stage explicitly exclude and remove any `.env` or `.ini` files.
- **Zero Server-Side Key Storage**: API keys live only in the browser's `sessionStorage` and are never logged or written to disk.
- **Least-Privilege Container**: Runs as unprivileged user `appuser` inside `python:3.12-slim`.
- **Safe Public Sharing**: `.gitignore` blocks `.env`, `*.ini`, `credentials.json`, `cred.yaml`, and generated `.xlsx`/`.png` artifacts from accidental commits.

---

## Acknowledgements

- Built on Google's open-source [Google Threat Intelligence MCP Server (`mcp-security/server/gti`)](https://github.com/google/mcp-security).
- Uses [MITRE ATT&CK® STIX 2.1 Enterprise Data](https://github.com/mitre-attack/attack-stix-data).
