import asyncio
import json
import os
import queue
import threading
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel

from agents.sentinel_graph import build_aegis_graph
from tools.sarif_exporter import export_report_to_sarif

app = FastAPI(
    title="BUGSAFE AI Enterprise API",
    description="Autonomous Application Security & Taint Analysis Engine (REST + Real-Time SSE)",
    version="2.0.0",
)

# Allow Next.js frontend (localhost:3000) and production origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AuditRequest(BaseModel):
    target_directory: str


@app.get("/api/health")
def health_check():
    return {
        "status": "operational",
        "service": "BUGSAFE AI Engine",
        "version": "2.0.0",
        "llm_configured": bool(os.getenv("GROQ_API_KEY")),
    }


@app.post("/api/audit/sync")
def run_audit_sync(req: AuditRequest):
    """Synchronous JSON + SARIF audit endpoint for CI/CD and API integrations."""
    target = os.path.abspath(req.target_directory)
    if not os.path.isdir(target):
        raise HTTPException(status_code=400, detail=f"Target directory not found: {target}")

    graph = build_aegis_graph()
    result = graph.invoke({"target_directory": target})
    report = result["final_report"]
    sarif_payload = export_report_to_sarif(report, target)

    return JSONResponse(
        content={
            "report": report.model_dump(),
            "sarif": sarif_payload,
        }
    )


@app.get("/api/audit/stream")
async def stream_audit(target: str = Query(..., description="Absolute or relative path to repository")):
    """Real-time Server-Sent Events (SSE) stream for the Next.js SOC Dashboard."""
    abs_target = os.path.abspath(target)
    if not os.path.isdir(abs_target):
        raise HTTPException(status_code=400, detail=f"Target directory not found: {abs_target}")

    event_q: queue.Queue = queue.Queue()

    def on_agent_event(agent: str, message: str):
        event_q.put({"type": "telemetry", "agent": agent, "message": message})

    def worker():
        try:
            graph = build_aegis_graph(event_callback=on_agent_event)
            final_state = graph.invoke({"target_directory": abs_target})
            report = final_state["final_report"]
            sarif_data = export_report_to_sarif(report, abs_target)
            event_q.put({
                "type": "complete",
                "report": report.model_dump(),
                "sarif": sarif_data,
            })
        except Exception as exc:
            event_q.put({"type": "error", "message": str(exc)})
        finally:
            event_q.put(None)

    threading.Thread(target=worker, daemon=True).start()

    async def sse_generator():
        while True:
            try:
                item = await asyncio.to_thread(event_q.get, timeout=1.0)
                if item is None:
                    break
                yield f"data: {json.dumps(item)}\n\n"
            except queue.Empty:
                # Keep-alive heartbeat so browser SSE connection never drops
                yield ": heartbeat\n\n"

    return StreamingResponse(sse_generator(), media_type="text/event-stream")