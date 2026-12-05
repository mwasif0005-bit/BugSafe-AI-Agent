import os
import shutil
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax
from agent import build_sentinel_graph, apply_security_fixes
from tools import clone_github_repo

console = Console()

def clean_code_block(code_str: str) -> str:
    """Markdown backticks (```python) ko saaf karta hai taake clean code dikhe."""
    lines = code_str.strip().splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].startswith("```"):
        lines = lines[:-1]
    return "\n".join(lines).strip()

def save_markdown_report(report, target_name: str, output_file="SECURITY_AUDIT_REPORT.md"):
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("# 🛡️ SentinelCode AI — Security & Code Audit Report\n\n")
        f.write(f"**Target Audited:** `{target_name}`\n")
        f.write(f"**Overall Security Score:** `{report.overall_security_score}/100`\n\n")
        f.write(f"## 📋 Project Overview\n{report.project_summary}\n\n")
        f.write("## 🚨 Discovered Vulnerabilities & Fixes\n\n")
        
        if not report.findings:
            f.write("✅ Koi critical security vulnerability nahi mili!\n\n")
        else:
            for idx, item in enumerate(report.findings, 1):
                clean_fix = clean_code_block(item.secure_fix_code)
                f.write(f"### {idx}. [{item.severity}] {item.vulnerability_type}\n")
                f.write(f"- **File:** `{item.file_path}`\n")
                f.write(f"- **Location:** `{item.line_hint}`\n")
                f.write(f"- **Explanation:** {item.explanation}\n\n")
                f.write("**Secure Fix Code:**\n```python\n")
                f.write(f"{clean_fix}\n```\n\n---\n\n")
                
        f.write("## 💡 Top Recommendations\n")
        for rec in report.recommendations:
            f.write(f"- {rec}\n")

def main():
    console.print(Panel.fit(
        "[bold cyan]🛡️ SENTINELCODE AI — AUTONOMOUS SECURITY & CODE AUDITOR[/bold cyan]\n"
        "[dim]Multi-Agent Architecture (Architect -> Security Auditor -> Senior Fixer -> HITL Patcher)[/dim]",
        border_style="cyan"
    ))

    user_input = console.input(
        "\n[bold yellow]📂 Local folder path ya GitHub Repo URL enter karein (e.g. test_target ya https://github.com/...): [/bold yellow]"
    ).strip()

    if not user_input:
        user_input = "."

    is_github_repo = user_input.startswith("http://") or user_input.startswith("https://")
    temp_repo_dir = None

    try:
        if is_github_repo:
            with console.status(f"[bold blue]🌐 GitHub repository clone ho rahi hai: {user_input}...[/bold blue]", spinner="dots"):
                temp_repo_dir = clone_github_repo(user_input)
            target_dir = temp_repo_dir
            console.print("[bold green]✅ Repository successfully cloned![/bold green]")
        else:
            target_dir = user_input
            if not os.path.exists(target_dir):
                console.print(f"[bold red]❌ Error: Folder '{target_dir}' nahi mila![/bold red]")
                return

        app = build_sentinel_graph()

        with console.status("[bold green]🤖 Agents kaam kar rahe hain (Scanning -> Auditing -> Generating Fixes)...[/bold green]", spinner="dots"):
            result = app.invoke({"target_directory": target_dir})

        report = result["final_report"]

        # Score Color Logic
        score = report.overall_security_score
        score_color = "green" if score >= 80 else ("yellow" if score >= 50 else "red")

        console.print(f"\n[bold]📊 Overall Security Score:[/bold] [{score_color}]{score}/100[/{score_color}]")
        console.print(Panel(report.project_summary, title="[bold blue]Project Overview[/bold blue]", border_style="blue"))

        if report.findings:
            table = Table(title="🚨 Discovered Vulnerabilities", show_lines=True)
            table.add_column("Severity", style="bold")
            table.add_column("Type", style="cyan")
            table.add_column("File", style="magenta")
            table.add_column("Issue Summary")

            for item in report.findings:
                sev_color = "red" if item.severity in ["CRITICAL", "HIGH"] else "yellow"
                table.add_row(
                    f"[{sev_color}]{item.severity}[/{sev_color}]",
                    item.vulnerability_type,
                    os.path.basename(item.file_path),
                    item.explanation
                )
            console.print(table)

            console.print("\n[bold green]🔧 Recommended Secure Fixes:[/bold green]")
            for idx, item in enumerate(report.findings, 1):
                clean_fix = clean_code_block(item.secure_fix_code)
                console.print(f"\n[bold]{idx}. {item.vulnerability_type} ({os.path.basename(item.file_path)})[/bold]")
                console.print(Syntax(clean_fix, "python", theme="monokai", line_numbers=True))

            # HUMAN-IN-THE-LOOP (Sirf local folders ke liye)
            if not is_github_repo:
                choice = console.input(
                    "\n[bold yellow]🛡️ [HUMAN-IN-THE-LOOP] Kya aap chahte hain ke agent backup (.bak) bana kar in fixes ko files mein apply kar de? (y/n): [/bold yellow]"
                ).strip().lower()

                if choice == "y":
                    with console.status("[bold green]⚙️ Secure patches apply ho rahe hain aur backups ban rahe hain...[/bold green]", spinner="dots"):
                        fixed_files = apply_security_fixes(report)
                    console.print("[bold green]✅ Zabardast! Yeh files safely patch kar di gayi hain (purani files ka .bak backup mehfooz hai):[/bold green]")
                    for f in fixed_files:
                        console.print(f"   • [cyan]{f}[/cyan] (Backup: [dim]{f}.bak[/dim])")
                else:
                    console.print("[dim]ℹ️ Auto-fix skip kar diya gaya. Koi file modify nahi hui.[/dim]")
        else:
            console.print("[bold green]✅ Zabardast! Koi security vulnerability nahi mili.[/bold green]")

        save_markdown_report(report, user_input)
        console.print("\n[bold cyan]📄 Complete report 'SECURITY_AUDIT_REPORT.md' file mein save kar di gayi hai![/bold cyan]")

    except Exception as e:
        console.print(f"[bold red]❌ Error: {str(e)}[/bold red]")
    finally:
        if temp_repo_dir and os.path.exists(temp_repo_dir):
            shutil.rmtree(temp_repo_dir, ignore_errors=True)
            console.print("[dim]🧹 Temporary cloned repository cleaned up.[/dim]")

if __name__ == "__main__":
    main()