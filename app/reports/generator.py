"""Run reports and Azure cost PDF/DOCX (section 14, D23). Numbers come from code."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from app.store.masking import mask_text

OUTPUT = Path("/tmp/ops-agent-reports")
OUTPUT.mkdir(parents=True, exist_ok=True)


def build_run_report(run_id: str, store) -> str:
    run = store.get("runs", run_id) or {}
    approvals = store.find("approvals", run_id=run_id)
    builds = store.find("jenkins_builds", run_id=run_id)
    images = store.find("images", run_id=run_id)
    commands = store.find("vm_commands", run_id=run_id)
    lines = [
        f"Run {run_id}  {run.get('workflow')}  {', '.join(run.get('services') or [])}",
        f"Requested by : {run.get('requested_by')}   State: {run.get('state')}",
        f"Shadow       : {run.get('shadow')}",
    ]
    for a in approvals:
        if a.get("decision"):
            lines.append(
                f"Approved by  : {a.get('approved_by')} ({a.get('role_at_time')} at the time) hash {a.get('plan_hash')}"
            )
    for img in images:
        lines.append(
            f"Images       : {img.get('acr_repo')}:{img.get('deployed_tag')} {img.get('deployed_digest')}"
        )
    for b in builds:
        lines.append(f"Pipelines    : {b.get('job')} #{b.get('number')} {b.get('result')}")
    for c in commands:
        lines.append(f"Commands     : {c.get('argv')} ({c.get('tier')})")
    # Each investigation step contributes the sentence the tool actually returned.
    for step in (run.get("plan") or {}).get("steps") or []:
        summary = (step.get("result") or {}).get("summary")
        command = (step.get("result") or {}).get("command")
        if summary:
            lines.append(f"Finding      : {step.get('tool')} — {summary}")
        if command:
            lines.append(f"Command      : {command}")
    return mask_text("\n".join(lines))


def render_cost_report(data: dict[str, Any]) -> dict[str, str]:
    """Write PDF (reportlab) and DOCX (python-docx) from cost totals."""
    title = f"Azure cost analysis — {data.get('month')}"
    pdf_path = OUTPUT / f"cost-{data.get('month')}.pdf"
    docx_path = OUTPUT / f"cost-{data.get('month')}.docx"
    _write_pdf(pdf_path, title, data)
    _write_docx(docx_path, title, data)
    return {"pdf": str(pdf_path), "docx": str(docx_path)}


def _write_pdf(path: Path, title: str, data: dict[str, Any]) -> None:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(str(path), pagesize=letter)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(72, 720, title)
    c.setFont("Helvetica", 11)
    y = 690
    lines = [
        f"Cost type: {data.get('cost_type')} (D18)",
        f"Total: {data.get('total')}  Previous: {data.get('previous_total')}",
        "By Azure service:",
    ]
    for row in data.get("by_service") or []:
        lines.append(f"  {row['name']}: {row['cost']}")
    lines.append("Idle resources:")
    for row in data.get("idle") or []:
        lines.append(f"  {row['type']} {row['name']}: {row['monthly']}/mo")
    for line in lines:
        c.drawString(72, y, line)
        y -= 16
    c.save()


def _write_docx(path: Path, title: str, data: dict[str, Any]) -> None:
    from docx import Document

    doc = Document()
    doc.add_heading(title, 0)
    doc.add_paragraph(f"Cost type: {data.get('cost_type')} (actual, D18)")
    doc.add_paragraph(f"Total {data.get('total')} vs previous {data.get('previous_total')}")
    table = doc.add_table(rows=1, cols=2)
    table.rows[0].cells[0].text = "Service"
    table.rows[0].cells[1].text = "Cost"
    for row in data.get("by_service") or []:
        cells = table.add_row().cells
        cells[0].text = row["name"]
        cells[1].text = str(row["cost"])
    doc.save(str(path))
