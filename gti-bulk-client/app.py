"""FastAPI Web UI & API server for the Google Threat Intelligence (GTI) Bulk Search MCP Client."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from auth import (
    authenticate_password,
    create_session_token,
    get_session_ttl_seconds,
    hash_password,
    is_auth_enabled,
    login_rate_limiter,
    verify_session_token,
)

from threat_actor_runner import (
    TA_PROFILE_COLUMNS,
    TECHNIQUE_FREQ_COLUMNS,
    export_styled_report_excel_bytes,
    parse_actor_list_text,
    run_threat_actor_analysis,
)
from abuseipdb import render_abuseipdb_offences_donut_png_bytes
from extractor import (
    CSV_COLUMNS,
    export_records_to_csv,
    render_virustotal_tags_donut_png_bytes,
)
from ioc_parser import (
    ParsedIndicator,
    classify_indicator,
    parse_bulk_text,
    parse_csv_content,
)
from mcp_client import GTI_SERVER_ROOT, GTIBulkMCPClient

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"

app = FastAPI(
    title="GTI Bulk Search MCP Client",
    description="Bulk threat intelligence lookup client for Hashes, Domains, IPs, and URLs powered by the Google Threat Intelligence MCP Server.",
    version="1.0.0",
)

# CORS configuration (defaults to permissive for local dev; restrict via ALLOWED_ORIGINS in .env)
_raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
_allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()] or ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "X-CSV-Columns"],
)


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def require_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Enforces Bearer session token when AUTH_ADMIN_PASSWORD_HASH or AUTH_TEAM_PASSWORD_HASH is set."""
    if not is_auth_enabled():
        return {"role": "admin", "auth_enabled": False}
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required. Please log in.")
    token = authorization.split(" ", 1)[1].strip()
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Session expired or invalid. Please log in again.")
    return payload


def require_admin(session: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    """Restricts endpoint to Master Admin sessions."""
    if session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Master Admin privileges required.")
    return session


class LoginRequest(BaseModel):
    password: str = Field(..., min_length=1, description="Master Admin or Shared Team password")


class HashPasswordRequest(BaseModel):
    password: str = Field(..., min_length=8, description="New password to hash (min 8 chars)")


class ParseTextRequest(BaseModel):
    text: str = Field(default="", description="Raw text containing indicators")
    csv_content: str | None = Field(default=None, description="Optional raw CSV file content")
    column_name: str | None = Field(default=None, description="Optional CSV column name")
    deduplicate: bool = Field(default=True, description="Remove duplicate indicators")


class BulkSearchRequest(BaseModel):
    text: str = Field(default="", description="Raw text containing indicators")
    csv_content: str | None = Field(default=None, description="Optional raw CSV content")
    indicators: list[str] | None = Field(
        default=None, description="Optional explicit list of indicator strings"
    )
    deduplicate: bool = Field(default=True, description="Deduplicate indicators before querying")
    vt_api_key: str | None = Field(
        default=None, description="Optional VT_APIKEY override for this session"
    )
    abuseipdb_api_key_1: str | None = Field(
        default=None, description="Optional AbuseIPDB primary API key override"
    )
    abuseipdb_api_key_2: str | None = Field(
        default=None, description="Optional AbuseIPDB failover API key override"
    )
    max_concurrency: int = Field(
        default=5, ge=1, le=20, description="Max concurrent MCP tool requests"
    )


class ExportCSVRequest(BaseModel):
    records: list[dict[str, Any]]


class ThreatActorRunRequest(BaseModel):
    actors_text: str = Field(default="", description="Threat actor names (newline or comma separated)")
    vt_api_key: str | None = Field(default=None, description="VirusTotal / GTI API key (BYOK)")
    run_mitre_matrix: bool = Field(default=True, description="Generate MITRE ATT&CK Enterprise Matrix outputs")
    run_threat_profiles: bool = Field(default=True, description="Generate Threat Actor Profile & Key Tactic outputs")


class ThreatActorExcelRequest(BaseModel):
    records: list[dict[str, Any]]
    columns: list[str]
    filename: str = Field(default="report.xlsx")
    sheet_name: str = Field(default="Information")
    wrap_commas_in_cols: list[str] | None = Field(default=None)
    style: str = Field(default="profile", description="'profile' or 'table'")


def _summarize_parsed(items: list[ParsedIndicator]) -> dict[str, Any]:
    """Computes summary counts by indicator type."""
    counts = {
        "total": len(items),
        "valid": sum(1 for i in items if i.valid),
        "invalid": sum(1 for i in items if not i.valid),
        "hash": sum(1 for i in items if i.indicator_type == "hash"),
        "domain": sum(1 for i in items if i.indicator_type == "domain"),
        "ip": sum(1 for i in items if i.indicator_type == "ip"),
        "url": sum(1 for i in items if i.indicator_type == "url"),
        "cve": sum(1 for i in items if i.indicator_type == "cve"),
        "unknown": sum(1 for i in items if i.indicator_type == "unknown"),
    }
    return {
        "counts": counts,
        "indicators": [i.to_dict() for i in items],
    }


def _resolve_indicators_from_request(req: BulkSearchRequest) -> list[ParsedIndicator]:
    """Extracts and classifies indicators from a BulkSearchRequest."""
    combined: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    def _add_items(items: list[ParsedIndicator]) -> None:
        for item in items:
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    if req.indicators:
        _add_items([classify_indicator(x) for x in req.indicators if x and x.strip()])
    if req.text and req.text.strip():
        _add_items(parse_bulk_text(req.text, deduplicate=req.deduplicate))
    if req.csv_content and req.csv_content.strip():
        _add_items(parse_csv_content(req.csv_content, deduplicate=req.deduplicate))

    return combined


@app.get("/", response_class=HTMLResponse)
async def index() -> Response:
    """Serves the main Web UI dashboard."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Frontend UI index.html not found.")
    return FileResponse(str(index_file), headers={"Cache-Control": "no-store"})


@app.get("/api/auth/config")
async def auth_config() -> dict[str, Any]:
    """Returns whether login authentication is enabled on this server."""
    return {
        "auth_enabled": is_auth_enabled(),
        "session_ttl_hours": round(get_session_ttl_seconds() / 3600, 2),
    }


@app.post("/api/auth/login")
async def auth_login(req: LoginRequest, request: Request) -> dict[str, Any]:
    """Authenticates Master Admin or Shared Team password with IP rate limiting."""
    if not is_auth_enabled():
        return {"auth_enabled": False, "role": "admin", "token": "", "expires_at": 0}

    client_ip = _get_client_ip(request)
    allowed, retry_after = login_rate_limiter.check_allowed(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    role = authenticate_password(req.password)
    if not role:
        remaining = login_rate_limiter.record_failure(client_ip)
        msg = (
            f"Invalid password. {remaining} attempt(s) remaining before temporary lockout."
            if remaining > 0
            else "Invalid password. Too many failed attempts — temporarily locked out."
        )
        raise HTTPException(status_code=401, detail=msg)

    login_rate_limiter.clear_ip(client_ip)
    token, expires_at = create_session_token(role=role)
    return {
        "auth_enabled": True,
        "role": role,
        "token": token,
        "expires_at": expires_at,
    }


@app.get("/api/auth/verify")
async def auth_verify(session: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    """Validates the current session token and returns role and expiry."""
    return {
        "authenticated": True,
        "auth_enabled": is_auth_enabled(),
        "role": session.get("role", "team"),
        "expires_at": session.get("exp", 0),
    }


@app.get("/api/auth/admin/lockouts", dependencies=[Depends(require_admin)])
async def admin_get_lockouts() -> dict[str, Any]:
    """Returns active rate-limit failure/lockout records (Master Admin only)."""
    return {"entries": login_rate_limiter.get_lockout_summary()}


@app.post("/api/auth/admin/clear-lockouts", dependencies=[Depends(require_admin)])
async def admin_clear_lockouts() -> dict[str, Any]:
    """Clears all IP rate-limit lockouts (Master Admin only)."""
    cleared = login_rate_limiter.clear_all()
    return {"cleared": cleared}


@app.post("/api/auth/admin/hash-password", dependencies=[Depends(require_admin)])
async def admin_hash_password(req: HashPasswordRequest) -> dict[str, str]:
    """Generates a salted PBKDF2-SHA256 hash for rotating password env vars (Admin only)."""
    return {"hash": hash_password(req.password)}


@app.get("/api/status", dependencies=[Depends(require_auth)])
async def mcp_status() -> dict[str, Any]:
    """Checks MCP server availability and lists available tools (BYOK mode — no server keys stored)."""
    server_exists = (GTI_SERVER_ROOT / "gti_mcp" / "server.py").exists()
    tools: list[dict[str, Any]] = []
    error: str | None = None

    if server_exists:
        try:
            client = GTIBulkMCPClient(transport="stdio")
            tools = await client.list_server_tools()
        except Exception as exc:
            error = str(exc)

    return {
        "server_available": server_exists and error is None,
        "server_path": str(GTI_SERVER_ROOT / "gti_mcp" / "server.py"),
        "mcp_tools_count": len(tools),
        "mcp_tools": tools,
        "bulk_mapped_tools": {
            "hash": "get_file_report",
            "domain": "get_domain_report",
            "ip": "get_ip_address_report + AbuseIPDB",
            "url": "get_url_report",
        },
        "csv_columns": CSV_COLUMNS,
        "error": error,
    }


@app.post("/api/parse", dependencies=[Depends(require_auth)])
async def parse_indicators_endpoint(req: ParseTextRequest) -> dict[str, Any]:
    """Auto-detects indicator types from raw text and/or CSV content."""
    combined: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    if req.text and req.text.strip():
        for item in parse_bulk_text(req.text, deduplicate=req.deduplicate):
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    if req.csv_content and req.csv_content.strip():
        for item in parse_csv_content(
            req.csv_content, deduplicate=req.deduplicate, column_name=req.column_name
        ):
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    return _summarize_parsed(combined)


@app.post("/api/upload-csv", dependencies=[Depends(require_auth)])
async def upload_csv_endpoint(
    file: UploadFile = File(...),
    deduplicate: bool = Form(True),
    column_name: str | None = Form(None),
) -> dict[str, Any]:
    """Parses an uploaded CSV or text file and auto-detects all indicators."""
    content = await file.read()
    filename = (file.filename or "").lower()
    if filename.endswith(".txt"):
        text = content.decode("utf-8-sig", errors="replace")
        parsed = parse_bulk_text(text, deduplicate=deduplicate)
    else:
        parsed = parse_csv_content(
            content, deduplicate=deduplicate, column_name=column_name
        )
    summary = _summarize_parsed(parsed)
    summary["filename"] = file.filename
    return summary


@app.post("/api/search", dependencies=[Depends(require_auth)])
async def search_bulk_endpoint(req: BulkSearchRequest) -> dict[str, Any]:
    """Executes a bulk MCP search and returns all results as JSON + CSV text."""
    indicators = _resolve_indicators_from_request(req)
    if not indicators:
        raise HTTPException(
            status_code=400, detail="No indicators provided for bulk search."
        )

    abuse_override = [k for k in (req.abuseipdb_api_key_1, req.abuseipdb_api_key_2) if k and k.strip()] or None
    client = GTIBulkMCPClient(
        vt_api_key=req.vt_api_key,
        abuseipdb_api_keys=abuse_override,
        max_concurrency=req.max_concurrency,
    )
    records = await client.bulk_search(indicators)
    csv_text = export_records_to_csv(records)

    verdict_counts: dict[str, int] = {}
    for r in records:
        v = r.get("verdict", "UNKNOWN")
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    abuse_donut_b64: str | None = None
    abuse_offence_counts: list[dict[str, Any]] = []
    if abuse_override:
        png_bytes, abuse_offence_counts = await asyncio.to_thread(
            render_abuseipdb_offences_donut_png_bytes, records
        )
        abuse_donut_b64 = base64.b64encode(png_bytes).decode("ascii")

    vt_tags_donut_b64: str | None = None
    vt_tag_counts: list[dict[str, Any]] = []
    if (req.vt_api_key or "").strip():
        vt_png_bytes, vt_tag_counts = await asyncio.to_thread(
            render_virustotal_tags_donut_png_bytes, records
        )
        vt_tags_donut_b64 = base64.b64encode(vt_png_bytes).decode("ascii")

    return {
        "total": len(records),
        "verdict_counts": verdict_counts,
        "records": records,
        "csv": csv_text,
        "abuseipdb_donut_png_b64": abuse_donut_b64,
        "abuseipdb_offence_counts": abuse_offence_counts,
        "vt_tags_donut_png_b64": vt_tags_donut_b64,
        "vt_tag_counts": vt_tag_counts,
    }


@app.post("/api/search/stream", dependencies=[Depends(require_auth)])
async def search_bulk_stream_endpoint(req: BulkSearchRequest) -> StreamingResponse:
    """Streams bulk search progress and individual indicator results as NDJSON."""
    indicators = _resolve_indicators_from_request(req)
    if not indicators:
        raise HTTPException(
            status_code=400, detail="No indicators provided for bulk search."
        )

    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    async def _progress_cb(completed: int, total: int, record: dict[str, Any]) -> None:
        await queue.put(
            {
                "event": "result",
                "completed": completed,
                "total": total,
                "record": record,
            }
        )

    async def _runner() -> None:
        try:
            abuse_override = [k for k in (req.abuseipdb_api_key_1, req.abuseipdb_api_key_2) if k and k.strip()] or None
            client = GTIBulkMCPClient(
                vt_api_key=req.vt_api_key,
                abuseipdb_api_keys=abuse_override,
                max_concurrency=req.max_concurrency,
            )
            records = await client.bulk_search(
                indicators, progress_callback=_progress_cb
            )
            csv_text = export_records_to_csv(records)
            abuse_donut_b64: str | None = None
            abuse_offence_counts: list[dict[str, Any]] = []
            if abuse_override:
                png_bytes, abuse_offence_counts = await asyncio.to_thread(
                    render_abuseipdb_offences_donut_png_bytes, records
                )
                abuse_donut_b64 = base64.b64encode(png_bytes).decode("ascii")
            vt_tags_donut_b64: str | None = None
            vt_tag_counts: list[dict[str, Any]] = []
            if (req.vt_api_key or "").strip():
                vt_png_bytes, vt_tag_counts = await asyncio.to_thread(
                    render_virustotal_tags_donut_png_bytes, records
                )
                vt_tags_donut_b64 = base64.b64encode(vt_png_bytes).decode("ascii")
            await queue.put(
                {
                    "event": "complete",
                    "total": len(records),
                    "records": records,
                    "csv": csv_text,
                    "abuseipdb_donut_png_b64": abuse_donut_b64,
                    "abuseipdb_offence_counts": abuse_offence_counts,
                    "vt_tags_donut_png_b64": vt_tags_donut_b64,
                    "vt_tag_counts": vt_tag_counts,
                }
            )
        except Exception as exc:
            await queue.put({"event": "error", "message": str(exc)})
        finally:
            await queue.put(None)

    async def _event_generator():
        task = asyncio.create_task(_runner())
        try:
            yield json.dumps(
                {
                    "event": "start",
                    "total": len(indicators),
                    "parsed": _summarize_parsed(indicators)["counts"],
                }
            ) + "\n"
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield json.dumps(item) + "\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _event_generator(),
        media_type="application/x-ndjson",
    )


@app.post("/api/export-csv", dependencies=[Depends(require_auth)])
async def export_csv_endpoint(req: ExportCSVRequest) -> Response:
    """Generates a downloadable structured CSV file from search records."""
    csv_data = export_records_to_csv(req.records)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="gti_bulk_search_results.csv"',
            "X-CSV-Columns": ",".join(CSV_COLUMNS),
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/export-abuseipdb-donut", dependencies=[Depends(require_auth)])
async def export_abuseipdb_donut_endpoint(req: ExportCSVRequest) -> Response:
    """Generates a downloadable PNG donut chart of AbuseIPDB | Web offences."""
    png_bytes, _ = await asyncio.to_thread(
        render_abuseipdb_offences_donut_png_bytes, req.records
    )
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={
            "Content-Disposition": 'attachment; filename="abuseipdb_offences_donut.png"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/export-vt-tags-donut", dependencies=[Depends(require_auth)])
async def export_vt_tags_donut_endpoint(req: ExportCSVRequest) -> Response:
    """Generates a downloadable PNG donut chart of VirusTotal | tags."""
    png_bytes, _ = await asyncio.to_thread(
        render_virustotal_tags_donut_png_bytes, req.records
    )
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={
            "Content-Disposition": 'attachment; filename="virustotal_tags_donut.png"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/threat-actors/stream", dependencies=[Depends(require_auth)])
async def threat_actors_stream_endpoint(req: ThreatActorRunRequest) -> StreamingResponse:
    """Runs MITRE ATT&CK Matrix and/or Threat Actor Profile generator in memory with BYOK key."""
    actors = parse_actor_list_text(req.actors_text)
    if not actors:
        raise HTTPException(status_code=400, detail="Please enter or upload at least one threat actor name.")
    if not req.run_mitre_matrix and not req.run_threat_profiles:
        raise HTTPException(status_code=400, detail="Select at least one function (MITRE Matrix or Threat Profiles).")
    if not (req.vt_api_key or "").strip():
        raise HTTPException(status_code=400, detail="VirusTotal / GTI API Key is required.")

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    def _progress_cb(payload: dict[str, Any]) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, payload)

    async def _runner() -> None:
        try:
            result = await asyncio.to_thread(
                run_threat_actor_analysis,
                actors=actors,
                vt_api_key=req.vt_api_key or "",
                run_mitre_matrix=req.run_mitre_matrix,
                run_threat_profiles=req.run_threat_profiles,
                progress_cb=_progress_cb,
            )
            await queue.put({"event": "complete", **result})
        except Exception as exc:
            await queue.put({"event": "error", "message": str(exc)})
        finally:
            await queue.put(None)

    async def _event_generator():
        task = asyncio.create_task(_runner())
        try:
            yield json.dumps({"event": "start", "total": len(actors)}) + "\n"
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield json.dumps({"event": "heartbeat"}) + "\n"
                    continue
                if item is None:
                    break
                yield json.dumps(item) + "\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _event_generator(),
        media_type="application/x-ndjson",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"},
    )


@app.post("/api/threat-actors/export-excel", dependencies=[Depends(require_auth)])
async def threat_actors_export_excel_endpoint(req: ThreatActorExcelRequest) -> Response:
    """Exports styled Excel reports for Threat Actor Profiles, Combined Tactics, or MITRE Frequency."""
    safe_name = "".join(c for c in req.filename if c.isalnum() or c in ("-", "_", ".", " ")).strip(".") or "report.xlsx"
    if not safe_name.lower().endswith(".xlsx"):
        safe_name += ".xlsx"

    xlsx_bytes = export_styled_report_excel_bytes(
        records=req.records,
        columns=req.columns,
        sheet_name=req.sheet_name,
        wrap_commas_in_cols=req.wrap_commas_in_cols,
        style=req.style,
    )
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Cache-Control": "no-store",
        },
    )


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8080"))
    uvicorn.run("app:app", host=host, port=port, reload=False)
