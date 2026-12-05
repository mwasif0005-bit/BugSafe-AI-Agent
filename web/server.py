import asyncio
import os
import re
import shutil
import subprocess
import tempfile
from typing import List, Dict, Any
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from agents.sentinel_graph import build_aegis_graph

app = FastAPI(title="AEGIS-SENTINEL X | Autonomous Cyber Defense Platform")

class ScanRequest(BaseModel):
    target: str  # Local path OR GitHub URL

class PatchApplyRequest(BaseModel):
    file_path: str
    patched_code: str

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, agent: str, message: str):
        payload = {"agent": agent, "message": message}
        for connection in list(self.active_connections):
            try:
                await connection.send_json(payload)
            except Exception:
                self.disconnect(connection)

manager = ConnectionManager()

def _clone_github_repo(repo_url: str) -> str:
    if not re.match(r"^https://github\.com/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+(\.git)?/?$", repo_url):
        raise ValueError("Invalid GitHub URL. Format: https://github.com/user/repo")
    temp_dir = tempfile.mkdtemp(prefix="aegis_repo_")
    subprocess.run(["git", "clone", "--depth", "1", repo_url, temp_dir], check=True, capture_output=True, text=True)
    return temp_dir

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    html_path = os.path.join(os.path.dirname(__file__), "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())

@app.websocket("/ws/logs")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.post("/api/scan")
async def run_autonomous_audit(req: ScanRequest):
    target = req.target.strip()
    is_temp_repo = False
    scan_dir = target

    loop = asyncio.get_running_loop()

    def thread_safe_emit(agent_name: str, msg: str):
        asyncio.run_coroutine_threadsafe(manager.broadcast(agent_name, msg), loop)

    try:
        if target.startswith("https://github.com/"):
            await manager.broadcast("SYSTEM", f"Cloning remote repository: {target} ...")
            scan_dir = await asyncio.to_thread(_clone_github_repo, target)
            is_temp_repo = True
        elif not os.path.isdir(target):
            raise HTTPException(status_code=400, detail=f"Directory not found: {target}")

        graph = build_aegis_graph(event_callback=thread_safe_emit)

        def execute_graph():
            return graph.invoke({"target_directory": scan_dir})

        final_state = await asyncio.to_thread(execute_graph)
        report = final_state.get("final_report")

        if not report:
            raise HTTPException(status_code=500, detail="Agent failed to generate audit report.")

        # Agar temp GitHub repo tha toh file paths ko clean relative paths dikhayein
        report_dict = report.model_dump()
        report_dict["is_remote_repo"] = is_temp_repo
        return report_dict

    except Exception as e:
        await manager.broadcast("ERROR", str(e))
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if is_temp_repo and os.path.exists(scan_dir):
            shutil.rmtree(scan_dir, ignore_errors=True)

@app.post("/api/apply-patch")
async def apply_verified_patch(req: PatchApplyRequest):
    if not os.path.exists(req.file_path):
        raise HTTPException(status_code=404, detail="Target file not found on local disk.")

    backup_path = req.file_path + ".bak"
    shutil.copy2(req.file_path, backup_path)

    with open(req.file_path, "w", encoding="utf-8") as f:
        f.write(req.patched_code)

    await manager.broadcast("DEFENSE_APPLIED", f"Patched {req.file_path} (Backup saved: {backup_path})")
    return {"status": "success", "backup": backup_path}