from __future__ import annotations

import io
import json
import os
from pathlib import Path
from typing import Any, Dict, Literal, Optional

import openpyxl
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, ORJSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from osint_engine import stream_investigation, test_ghunt_credentials


BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="BehindTheMail OSINT API",
    description="Real-time Reverse Email OSINT & Digital Footprint Intelligence JSON & SSE API",
    version="2.1.0",
    default_response_class=ORJSONResponse,
)

# Open CORS so Hugging Face Static Space and any external website/client can call the API directly
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class LookupBody(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    mode: str = Field(default="standard")
    normalize_gmail: bool = Field(default=False)


async def _run_sync_lookup(
    email: str,
    mode: str,
    normalize_gmail: bool,
    gemini_key: Optional[str] = None,
    ghunt_creds: Optional[str] = None,
) -> Dict[str, Any]:
    clean_mode = mode if mode in {"quick", "standard", "deep"} else "standard"
    final_data: Dict[str, Any] = {}
    async for ev in stream_investigation(
        email,
        mode=clean_mode,
        normalize_gmail=normalize_gmail,
        gemini_key=gemini_key,
        ghunt_creds=ghunt_creds,
    ):
        if ev["event"] == "error":
            raise HTTPException(status_code=400, detail=ev["data"]["message"])
        if ev["event"] == "complete":
            final_data = ev["data"]
    return final_data


class GhuntTestBody(BaseModel):
    creds: str = Field(..., min_length=10)


@app.post("/api/v1/ghunt/test")
async def ghunt_test(body: GhuntTestBody):
    return await test_ghunt_credentials(body.creds)


@app.get("/api/v1/health")
@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "BehindTheMail OSINT Backend",
        "version": "2.1.0",
        "ghunt_configured": bool(os.getenv("GHUNT_CREDS_JSON", "").strip()),
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        "endpoints": {
            "path_json_get": "/api/{mode}/{email} (mode: quick | standard | deep)",
            "direct_json_get": "/api/lookup?email=user@example.com&mode=standard",
            "quick_json_get": "/api/lookup/quick?email=user@example.com",
            "json_post": "/api/v1/lookup",
            "sse_stream": "/api/v1/lookup/stream?email=user@example.com&mode=standard",
            "swagger_docs": "/docs",
        },
    }


@app.get("/api/lookup")
@app.get("/api/v1/lookup")
async def lookup_get(
    email: str = Query(..., min_length=3, max_length=254, description="Target email address"),
    mode: str = Query(default="standard", description="quick | standard | deep"),
    normalize_gmail: bool = Query(default=False, description="Normalize Gmail dots and +tag"),
    pretty: bool = Query(default=False, description="Pretty-print JSON output"),
    x_gemini_key: Optional[str] = Header(default=None),
    x_ghunt_creds: Optional[str] = Header(default=None),
):
    """Direct GET JSON endpoint — call from browser, curl, fetch, Python, n8n, or any app."""
    data = await _run_sync_lookup(
        email=email,
        mode=mode,
        normalize_gmail=normalize_gmail,
        gemini_key=x_gemini_key,
        ghunt_creds=x_ghunt_creds,
    )
    if pretty:
        return Response(content=json.dumps(data, indent=2, ensure_ascii=False), media_type="application/json")
    return data


@app.get("/api/lookup/quick")
@app.get("/api/v1/lookup/quick")
async def lookup_quick_get(
    email: str = Query(..., min_length=3, max_length=254),
    normalize_gmail: bool = Query(default=False),
    x_gemini_key: Optional[str] = Header(default=None),
    x_ghunt_creds: Optional[str] = Header(default=None),
):
    """Fast (~1-2s) JSON endpoint running direct OSINT modules (without 80+ Holehe checks)."""
    return await _run_sync_lookup(
        email=email,
        mode="quick",
        normalize_gmail=normalize_gmail,
        gemini_key=x_gemini_key,
        ghunt_creds=x_ghunt_creds,
    )


@app.get("/api/{mode}/{email}")
async def lookup_by_mode_path(
    mode: Literal["quick", "standard", "deep"],
    email: str,
    normalize_gmail: bool = Query(default=False, description="Normalize Gmail dots and +tag"),
    pretty: bool = Query(default=False, description="Pretty-print JSON output"),
    x_gemini_key: Optional[str] = Header(default=None),
    x_ghunt_creds: Optional[str] = Header(default=None),
):
    """Direct path-based GET JSON endpoint: /api/quick/{email}, /api/standard/{email}, /api/deep/{email}."""
    data = await _run_sync_lookup(
        email=email,
        mode=mode,
        normalize_gmail=normalize_gmail,
        gemini_key=x_gemini_key,
        ghunt_creds=x_ghunt_creds,
    )
    if pretty:
        return Response(content=json.dumps(data, indent=2, ensure_ascii=False), media_type="application/json")
    return data


@app.get("/api/v1/lookup/stream")
async def lookup_stream(
    email: str = Query(..., min_length=3, max_length=254),
    mode: str = Query(default="standard"),
    normalize_gmail: bool = Query(default=False),
    gemini_key: Optional[str] = Query(default=None),
    ghunt_creds: Optional[str] = Query(default=None),
):
    if mode not in {"quick", "standard", "deep"}:
        mode = "standard"

    async def event_gen():
        async for ev in stream_investigation(
            email,
            mode=mode,
            normalize_gmail=normalize_gmail,
            gemini_key=gemini_key,
            ghunt_creds=ghunt_creds,
        ):
            payload = json.dumps(ev["data"], ensure_ascii=False)
            yield f"event: {ev['event']}\ndata: {payload}\n\n"

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/v1/lookup")
@app.post("/api/lookup")
async def lookup_json(
    body: LookupBody,
    x_gemini_key: Optional[str] = Header(default=None),
    x_ghunt_creds: Optional[str] = Header(default=None),
):
    return await _run_sync_lookup(
        email=body.email,
        mode=body.mode,
        normalize_gmail=body.normalize_gmail,
        gemini_key=x_gemini_key,
        ghunt_creds=x_ghunt_creds,
    )


@app.post("/api/v1/export/xlsx")
async def export_xlsx(result: Dict[str, Any]):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Summary"
    s = result.get("synthesis") or {}
    ws.append(["BehindTheMail OSINT Report"])
    ws.append(["Email", result.get("email")])
    ws.append(["Identity Name", s.get("name") or "Unknown"])
    ws.append(["Exposure Score", f"{s.get('score', 0)}/100 ({s.get('level', '')})"])
    ws.append(["Active Since", s.get("activeSince") or "Unknown"])
    ws.append(["Latest Activity", s.get("latestActivity") or "Unknown"])
    ws.append(["Summary", s.get("summary") or ""])

    ws_prof = wb.create_sheet("Profiles & Platforms")
    ws_prof.append(["Source", "Category", "Status", "Username", "Name", "Location", "URL"])
    for p in result.get("profiles") or []:
        ws_prof.append([p.get("source"), p.get("category"), "Found" if p.get("found") else "Not Found", p.get("username") or "", p.get("displayName") or "", p.get("location") or "", p.get("url") or ""])
    for a in result.get("accounts") or []:
        if a.get("exists"):
            ws_prof.append([a.get("platform"), a.get("category"), "Account Exists", "", "", "", a.get("url") or ""])

    ws_br = wb.create_sheet("Breaches")
    ws_br.append(["Breach", "Date", "Records", "Industry", "Exposed Data"])
    for b in (result.get("breaches") or {}).get("breaches") or []:
        ws_br.append([b.get("name"), b.get("date") or "", b.get("records") or "", b.get("industry") or "", ", ".join(b.get("exposedData") or [])])

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="behindthemail_{result.get("email", "report")}.xlsx"'},
    )


@app.get("/")
async def serve_index():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/styles.css")
async def serve_css():
    return FileResponse(BASE_DIR / "styles.css", media_type="text/css")


@app.get("/app.js")
async def serve_js():
    return FileResponse(BASE_DIR / "app.js", media_type="application/javascript")
