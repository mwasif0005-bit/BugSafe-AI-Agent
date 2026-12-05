import os
import time
from typing import TypedDict, List
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langgraph.graph import StateGraph, END

from tools import list_project_files, read_file_content
from schemas import AuditReport

load_dotenv()

class AgentState(TypedDict):
    target_directory: str
    discovered_files: List[str]
    raw_security_findings: str
    final_report: AuditReport

# Groq Model (Fast & High Limit)
llm = ChatGroq(
    model="openai/gpt-oss-120b",
    temperature=0.1
)

# NODE 1: Architect Agent (Saari valid code files ki list banana)
def architect_node(state: AgentState):
    directory = state["target_directory"]
    files = list_project_files.invoke({"directory_path": directory})
    
    valid_files = [
        f for f in files 
        if not f.startswith("Error:") and not f.startswith("Is folder")
    ]
    return {"discovered_files": valid_files}

# NODE 2: Security Auditor Agent (File-by-File Scanning — Heavy Repos ke liye Best!)
def auditor_node(state: AgentState):
    files = state["discovered_files"]
    
    if not files:
        return {"raw_security_findings": "Koi readable code files nahi milein audit karne ke liye."}
    
    all_findings = []
    
    # Har file ko alag-alag scan karein taake 8,000 TPM limit kabhi cross na ho
    for file_path in files[:8]:  # Top 8 code files scan karein
        raw_content = read_file_content.invoke({"file_path": file_path})
        # Har file ko max 2,500 chars tak trim karein (~650 tokens per file)
        trimmed_code = raw_content[:2500]
        
        prompt = f"""
        Tum ek Senior Cybersecurity Auditor ho. Is single file ka code analyze karo aur 
        sirf confirmed security vulnerabilities (Hardcoded API keys, SQLi, XSS, Command Injection, 
        Insecure Auth, Missing Validation) ya critical bugs short aur to-the-point likho.
        File path aur line/function hint zaroor do. Agar file safe hai toh "No major issues" likho.

        {trimmed_code}
        """
        
        response = llm.invoke(prompt)
        all_findings.append(f"=== FILE: {os.path.basename(file_path)} ===\n{response.content}")
        
        # Rate-limit safety ke liye har file ke baad 4 second ka pause
        time.sleep(4)
        
    return {"raw_security_findings": "\n\n".join(all_findings)}

# NODE 3: Senior Fixer & Reporter Agent (Sirf Findings se Structured Report Banana)
def reporter_node(state: AgentState):
    findings = state["raw_security_findings"]
    
    # Rate-limit reset ke liye pause
    time.sleep(5)
    
    structured_llm = llm.with_structured_output(AuditReport)
    
    prompt = f"""
    Tum ek Principal Security Engineer ho.
    Neeche di gayi file-by-file security audit findings ki base par ek complete, structured AuditReport tayyar karo.
    Har vulnerability ke liye exact secure replacement code ('secure_fix_code') zaroor likho.
    
    FILE-BY-FILE AUDITOR FINDINGS:
    {findings[:10000]}
    """
    
    report = structured_llm.invoke(prompt)
    return {"final_report": report}

# LangGraph Workflow
def build_sentinel_graph():
    workflow = StateGraph(AgentState)
    
    workflow.add_node("architect", architect_node)
    workflow.add_node("auditor", auditor_node)
    workflow.add_node("reporter", reporter_node)
    
    workflow.set_entry_point("architect")
    workflow.add_edge("architect", "auditor")
    workflow.add_edge("auditor", "reporter")
    workflow.add_edge("reporter", END)
    
    return workflow.compile()

import shutil

# NODE 4 (Human-in-the-Loop Action): Approved Fixes ko Files mein Apply Karna
def apply_security_fixes(report: AuditReport) -> list[str]:
    """
    User ki ijazat ke baad har vulnerable file ka .bak backup banata hai
    aur AI ke zariye secure fixed code file mein write karta hai.
    """
    # File path ke hisaab se findings ko group karein
    files_to_fix = {}
    for item in report.findings:
        if os.path.exists(item.file_path):
            files_to_fix.setdefault(item.file_path, []).append(item)

    updated_files = []

    for file_path, issues in files_to_fix.items():
        # 1. Safety Backup banayein (.bak)
        backup_path = f"{file_path}.bak"
        shutil.copy2(file_path, backup_path)

        # 2. Original file parhein
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            original_code = f.read()

        issues_summary = "\n".join(
            [f"- [{i.severity}] {i.vulnerability_type} ({i.line_hint}): {i.explanation}\nSuggested Fix:\n{i.secure_fix_code}" for i in issues]
        )

        prompt = f"""
        Tum ek Principal Security Engineer ho.
        Neeche di gayi original file mein batayi gayi saari security vulnerabilities ko fix karo.
        
        RULES:
        1. Sirf complete, valid, runnable Python code return karo.
        2. Koi markdown backticks (```python ya ```) ya extra explanation bilkul mat likho.
        3. Original file ki functionality kharab nahi honi chahiye, bas saare security bugs fix hone chahiye.

        VULNERABILITIES TO FIX:
        {issues_summary}

        ORIGINAL FILE CODE:
        {original_code}
        """

        response = llm.invoke(prompt)
        fixed_code = response.content.strip()

        # Agar phir bhi backticks aa jayein toh clean kar dein
        if fixed_code.startswith("```"):
            lines = fixed_code.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            fixed_code = "\n".join(lines).strip()

        # 3. Secure code file mein save karein
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(fixed_code + "\n")

        updated_files.append(file_path)
        time.sleep(3)  # Rate-limit safety

    return updated_files