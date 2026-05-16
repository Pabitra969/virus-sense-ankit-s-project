from __future__ import annotations

# BEGIN: ensure project root is importable
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
# END: ensure project root is importable

# app/pages/02_Bulk.py
import io, csv, json
import pandas as pd
import streamlit as st
import datetime

from app.utils.ui import setup_page, apply_theme
from app.utils.paths import ensure_dirs
from app.utils.engines import aggregate_scan, detect_ioc_type
from app.utils.secrets import get_vt_api_key
from scan import record_search, init_db, get_db_path

# PDF generation imports
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Spacer, Paragraph, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

setup_page("VirusLens — Cyber Threat Analyzer")
apply_theme()
ensure_dirs()

# Initialize DB for history tracking
try:
    DB_PATH = get_db_path()
    init_db(DB_PATH)
except Exception as db_err:
    DB_PATH = None
    st.warning(f"History database unavailable: {db_err}")

# Hero Section - Responsive
st.markdown("""
<div style="text-align: center; padding: clamp(1.5rem, 4vw, 2rem) 0;">
    <h1 style="font-size: clamp(2rem, 6vw, 3rem); margin-bottom: 0.5rem;">📦 Bulk Scan</h1>
    <p style="font-size: clamp(1rem, 3vw, 1.1rem); color: #94a3b8;">Scan multiple URLs or files at once</p>
</div>
""", unsafe_allow_html=True)

st.markdown("---")

# Responsive columns - stack on mobile
lcol, rcol = st.columns([1, 1], gap="medium")
with lcol:
    st.markdown("""
    <div style="background: rgba(30, 41, 59, 0.6); backdrop-filter: blur(20px); 
                border: 1px solid rgba(139, 92, 246, 0.2); border-radius: 16px; 
                padding: clamp(1.5rem, 4vw, 2rem); margin-bottom: 1rem;">
        <h3 style="margin-top: 0; color: #f1f5f9; font-size: clamp(1.1rem, 3vw, 1.3rem);">📄 Upload CSV</h3>
        <p style="color: #94a3b8; font-size: clamp(0.9rem, 2.5vw, 1rem); margin-bottom: 1.5rem;">Upload a CSV file with URLs or hashes</p>
    </div>
    """, unsafe_allow_html=True)
    
with rcol:
    st.markdown("""
    <div style="background: rgba(30, 41, 59, 0.6); backdrop-filter: blur(20px); 
                border: 1px solid rgba(139, 92, 246, 0.2); border-radius: 16px; 
                padding: clamp(1.5rem, 4vw, 2rem); margin-bottom: 1rem;">
        <h3 style="margin-top: 0; color: #f1f5f9; font-size: clamp(1.1rem, 3vw, 1.3rem);">📋 Paste IOCs</h3>
        <p style="color: #94a3b8; font-size: clamp(0.9rem, 2.5vw, 1rem); margin-bottom: 1.5rem;">Paste URLs or hashes (one per line)</p>
    </div>
    """, unsafe_allow_html=True)

# API key check
try:
    _ = get_vt_api_key()
except Exception as e:
    st.error(str(e))
    st.stop()

lc, rc = st.columns(2)

with lc:
    up = st.file_uploader("CSV with columns: input,type(optional)", type=["csv"])
    run_csv = st.button("Process CSV", key="run_csv")

with rc:
    txt = st.text_area("One per line (URL or hash)", height=260, placeholder="https://example.com\n44d88612fea8a8f36de82e1278abb02f")
    run_txt = st.button("Scan Pasted", key="run_txt")

def _extract_vt_details(res: dict) -> dict:
    """Extract detailed information from engine responses for report generation."""
    vt_details = {
        "overall_risk": res.get("overall_risk", ""),
        "type": res.get("type", ""),
    }
    
    # Extract data from VirusTotal raw response
    for eng in res.get("engines", []):
        if eng.get("engine") == "VirusTotal":
            raw = eng.get("raw", {})
            if not raw:
                continue
                
            data = raw.get("data", {})
            if not data:
                continue
                
            attrs = data.get("attributes", {})
            if not attrs:
                continue
            
            # URL Reputation & Categorization
            vt_details["reputation"] = str(attrs.get("reputation", "")) if attrs.get("reputation") else ""
            categories = attrs.get("categories", {})
            if isinstance(categories, dict) and categories:
                unique_cats = sorted(set(str(v) for v in categories.values() if v))
                vt_details["category"] = ", ".join(unique_cats[:5])
            else:
                vt_details["category"] = ""
            
            stats = attrs.get("last_analysis_stats", {}) or attrs.get("stats", {})
            if stats:
                harmless = stats.get("harmless", 0)
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                undetected = stats.get("undetected", 0)
                total = harmless + malicious + suspicious + undetected
                vt_details["counts"] = f"Clean: {harmless}, Malicious: {malicious}, Suspicious: {suspicious}, Undetected: {undetected} (Total: {total})"
            else:
                vt_details["counts"] = ""
            
            # Domain & Hosting Information
            vt_details["domain"] = str(data.get("id", "")) or ""
            vt_details["whois"] = "Available" if attrs.get("whois") else ""
            vt_details["country"] = str(attrs.get("country", "")) if attrs.get("country") else ""
            asn = attrs.get("asn")
            vt_details["asn"] = f"AS{asn}" if asn else ""
            
            # DNS Records & Network Artifacts
            dns_records = attrs.get("last_dns_records") or attrs.get("dns_records")
            vt_details["dns"] = "Available" if dns_records else ""
            ip_addrs = []
            if dns_records:
                for record_type, records in (dns_records.items() if isinstance(dns_records, dict) else []):
                    if isinstance(records, list):
                        for rec in records:
                            if isinstance(rec, dict) and rec.get("value"):
                                ip_addrs.append(str(rec.get("value")))
            vt_details["ips"] = ", ".join(ip_addrs[:5]) if ip_addrs else ""
            
            # Static Content Inspection
            vt_details["html_title"] = str(attrs.get("title", "")) if attrs.get("title") else ""
            outgoing_links = attrs.get("outgoing_links", [])
            if isinstance(outgoing_links, list) and outgoing_links:
                vt_details["scripts"] = f"{len(outgoing_links)} external resources found"
            else:
                vt_details["scripts"] = ""
            tags = attrs.get("tags", [])
            if isinstance(tags, list) and tags:
                vt_details["resources"] = ", ".join([str(t) for t in tags[:8]])
            else:
                vt_details["resources"] = ""
            
            # Dynamic Behavioral Analysis
            redirect_chain = attrs.get("redirection_chain", [])
            if isinstance(redirect_chain, list) and redirect_chain:
                vt_details["redirects"] = f"{len(redirect_chain)} redirect(s)"
            else:
                vt_details["redirects"] = ""
            downloads = attrs.get("downloaded_files", [])
            vt_details["downloads"] = f"{len(downloads)} file(s)" if downloads else ""
            behavior = attrs.get("behaviour_summary")
            vt_details["execution"] = "Behavior captured" if behavior else ""
            
            # Connections & Relationships
            relationships = data.get("relationships", {})
            linked_files = relationships.get("downloaded_files", {}).get("data", [])
            vt_details["linked"] = f"{len(linked_files)} items" if linked_files else ""
            comm_files = relationships.get("communicating_files", {}).get("data", [])
            vt_details["files"] = f"{len(comm_files)} files" if comm_files else ""
            contacted_domains = relationships.get("contacted_domains", {}).get("data", [])
            vt_details["domains"] = f"{len(contacted_domains)} domains" if contacted_domains else ""
            
            # SSL/TLS Certificate Information
            cert = attrs.get("last_https_certificate", {})
            if isinstance(cert, dict):
                vt_details["cert_issuer"] = str(cert.get("issuer", "")) if cert.get("issuer") else ""
                vt_details["cert_subject"] = str(cert.get("subject", "")) if cert.get("subject") else ""
                validity = cert.get("validity")
                if validity:
                    vt_details["cert_validity"] = f"Valid from {validity.get('not_before', '')} to {validity.get('not_after', '')}"
                else:
                    vt_details["cert_validity"] = ""
            else:
                vt_details["cert_issuer"] = ""
                vt_details["cert_subject"] = ""
                vt_details["cert_validity"] = ""
            
            # Antivirus / Engine Detections
            if stats:
                vt_details["av_stats"] = vt_details.get("counts", "")
            else:
                vt_details["av_stats"] = ""
            last_results = attrs.get("last_analysis_results", {})
            malicious_engs = []
            if isinstance(last_results, dict):
                for eng_name, result in last_results.items():
                    if isinstance(result, dict) and result.get("category") == "malicious":
                        malicious_engs.append(eng_name)
            vt_details["av_malicious"] = ", ".join(malicious_engs[:10]) if malicious_engs else ""
            
            # Heuristic & Machine Learning Scoring
            verdict = attrs.get("verdict")
            vt_details["ml_verdict"] = str(verdict) if verdict else ""
            ml_tags = attrs.get("tags", [])
            if isinstance(ml_tags, list) and ml_tags:
                vt_details["ml_tags"] = ", ".join([str(t) for t in ml_tags[:12]])
            else:
                vt_details["ml_tags"] = ""
            
            # Historical & Community Data
            votes = attrs.get("total_votes", {})
            if isinstance(votes, dict):
                harmless_votes = votes.get("harmless", 0)
                malicious_votes = votes.get("malicious", 0)
                if harmless_votes or malicious_votes:
                    vt_details["community"] = f"Safe: {harmless_votes}, Unsafe: {malicious_votes}"
                else:
                    vt_details["community"] = ""
            else:
                vt_details["community"] = ""
            
            first_sub = attrs.get("first_submission_date")
            if first_sub:
                try:
                    dt = datetime.datetime.fromtimestamp(first_sub)
                    vt_details["first_seen"] = dt.isoformat() + "Z"
                except:
                    vt_details["first_seen"] = str(first_sub)
            else:
                vt_details["first_seen"] = ""
            
            last_analysis = attrs.get("last_analysis_date")
            if last_analysis:
                try:
                    dt = datetime.datetime.fromtimestamp(last_analysis)
                    vt_details["last_seen"] = dt.isoformat() + "Z"
                except:
                    vt_details["last_seen"] = str(last_analysis)
            else:
                vt_details["last_seen"] = ""
            
            break
    
    # Extract data from urlscan.io if available
    for eng in res.get("engines", []):
        if eng.get("engine") == "urlscan.io":
            raw = eng.get("raw", {})
            verdicts = raw.get("verdicts", {})
            if verdicts:
                overall = verdicts.get("overall", {})
                if overall.get("malicious"):
                    if not vt_details.get("reputation"):
                        vt_details["reputation"] = "High risk (urlscan.io flagged)"
            break
    
    # Extract data from OTX if available
    for eng in res.get("engines", []):
        if eng.get("engine") == "AlienVault OTX":
            summary = eng.get("summary", {})
            pulses = summary.get("pulses", 0)
            if pulses and pulses > 0:
                if not vt_details.get("reputation"):
                    vt_details["reputation"] = f"Risk detected ({pulses} threat intelligence pulse(s))"
            break
    
    return vt_details


def _record_bulk_history(res: dict) -> None:
    """Persist each bulk scan result into the shared history database."""
    if not DB_PATH:
        return

    try:
        vt_details = _extract_vt_details(res)
        summary_parts = []
        for eng in res.get("engines", []):
            engine_name = eng.get("engine", "engine")
            eng_summary = eng.get("summary")
            if eng_summary:
                if isinstance(eng_summary, (dict, list)):
                    summary_parts.append(f"{engine_name}: {json.dumps(eng_summary)}")
                else:
                    summary_parts.append(f"{engine_name}: {eng_summary}")
        summary_text = " | ".join(summary_parts)
        record_search(
            scan_type=res.get("type", "bulk"),
            input_value=res.get("input", ""),
            summary=summary_text[:1000],
            risk_score=res.get("overall_risk", ""),
            vt_details=vt_details,
            db_path=DB_PATH,
        )
    except Exception as exc:
        st.warning(f"Failed to store scan history for {res.get('input', 'unknown')}: {exc}")

def _wrap_text(text: str, max_length: int = 100, style=None) -> Paragraph:
    """Wrap long text into a Paragraph that will fit within table cells."""
    if style is None:
        styles = getSampleStyleSheet()
        style = ParagraphStyle(
            "CellText",
            parent=styles["Normal"],
            fontSize=10,
            leading=12,
            wordWrap='CJK'
        )
    
    text = str(text) if text else ""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    
    if len(text) > max_length * 4:
        truncated = text[:max_length * 4]
        last_space = truncated.rfind(' ')
        if last_space > max_length * 3:
            text = truncated[:last_space] + "..."
        else:
            text = truncated + "..."
    
    return Paragraph(text, style)

def _make_metadata_table(scan_obj: dict):
    """Return a ReportLab Table for Metadata."""
    styles = getSampleStyleSheet()
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontSize=10,
        leading=12,
        wordWrap='CJK',
        spaceAfter=2
    )
    label_style = ParagraphStyle(
        "LabelText",
        parent=styles["Normal"],
        fontSize=10,
        leading=12,
        wordWrap='CJK'
    )
    
    scan_id = scan_obj.get("id", "")
    input_val = scan_obj.get("input", "") or scan_obj.get("target", "")
    scan_type = scan_obj.get("type", "")
    risk = scan_obj.get("risk", "") or scan_obj.get("overall_risk", "")
    summary = scan_obj.get("summary", "") or ""
    timestamp = scan_obj.get("timestamp", "") or datetime.datetime.utcnow().isoformat() + "Z"

    rows = [
        [_wrap_text("Input", style=label_style), _wrap_text(input_val, max_length=80, style=cell_style)],
        [_wrap_text("Type", style=label_style), _wrap_text(scan_type, style=cell_style)],
        [_wrap_text("Risk Score", style=label_style), _wrap_text(risk, style=cell_style)],
        [_wrap_text("Summary", style=label_style), _wrap_text(summary if summary else "No summary available", max_length=120, style=cell_style)],
        [_wrap_text("Timestamp (UTC)", style=label_style), _wrap_text(str(timestamp), style=cell_style)]
    ]

    tbl = Table(rows, colWidths=[180, 330])
    tbl.setStyle(TableStyle([
        ("GRID", (0,0), (-1,-1), 0.6, colors.black),
        ("BACKGROUND", (0,0), (0,-1), colors.whitesmoke),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 6),
        ("RIGHTPADDING", (0,0), (-1,-1), 6),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
    ]))
    return tbl

def _make_section_table(title: str, rows: list):
    """Create a two-column table for a section."""
    styles = getSampleStyleSheet()
    cell_style = ParagraphStyle(
        "SectionCellText",
        parent=styles["Normal"],
        fontSize=9,
        leading=11,
        wordWrap='CJK',
        spaceAfter=2
    )
    label_style = ParagraphStyle(
        "SectionLabelText",
        parent=styles["Normal"],
        fontSize=9,
        leading=11,
        wordWrap='CJK'
    )
    
    wrapped_rows = []
    for label, value in rows:
        wrapped_label = _wrap_text(str(label), max_length=50, style=label_style)
        wrapped_value = _wrap_text(str(value) if value else "Not available", max_length=100, style=cell_style)
        wrapped_rows.append([wrapped_label, wrapped_value])
    
    tbl = Table(wrapped_rows, colWidths=[180, 330])
    tbl.setStyle(TableStyle([
        ("GRID", (0,0), (-1,-1), 0.4, colors.grey),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 6),
        ("RIGHTPADDING", (0,0), (-1,-1), 6),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BACKGROUND", (0,0), (0,-1), colors.whitesmoke)
    ]))
    return tbl

def build_bulk_pdf_bytes(results: list) -> bytes:
    """
    Build and return PDF bytes for bulk scan results.
    Each result gets its own section with metadata and detailed analysis.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=36, bottomMargin=36, leftMargin=36, rightMargin=36)
    styles = getSampleStyleSheet()
    normal_style = styles["Normal"]
    heading_style = ParagraphStyle("Heading", parent=styles["Heading2"], fontSize=12, spaceAfter=6)
    title_style = ParagraphStyle("Title", parent=styles["Title"], fontSize=20, spaceAfter=12)

    story = []

    # Main title
    story.append(Paragraph("Bulk Scan Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.datetime.utcnow().isoformat()}Z", normal_style))
    story.append(Paragraph(f"Total Scans: {len(results)}", normal_style))
    story.append(Spacer(1, 12))

    # Process each result
    for idx, result in enumerate(results, 1):
        # Add page break for each new scan (except the first)
        if idx > 1:
            story.append(PageBreak())
        
        # Extract vt_details from result
        scan_obj = {
            "id": idx,
            "input": result.get("input", ""),
            "type": result.get("type", ""),
            "risk": result.get("overall_risk", ""),
            "summary": "",
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "vt_details": {}
        }
        
        # Build full result dict for extraction
        full_result = {
            "input": result.get("input", ""),
            "type": result.get("type", ""),
            "overall_risk": result.get("overall_risk", ""),
            "engines": result.get("engines", [])
        }
        
        # Extract vt_details
        vt_details = _extract_vt_details(full_result)
        scan_obj["vt_details"] = vt_details
        
        # Section title for this scan
        story.append(Paragraph(f"<b>Scan {idx}: {result.get('input', 'N/A')[:60]}</b>", heading_style))
        story.append(Spacer(1, 6))
        
        # Metadata table
        story.append(_make_metadata_table(scan_obj))
        story.append(Spacer(1, 12))
        
        # Helper function to get value or default
        def get_value(key: str, default: str) -> str:
            val = vt_details.get(key, "")
            return val if val and str(val).strip() else default
        
        # Sections list - 10 sections
        sections = [
            ("1. URL Reputation & Categorization", [
                ["Reputation", get_value("reputation", "No reputation / categorization details available.")],
                ["Category", get_value("category", "No category information available.")],
                ["Harmless/Malicious Counts", get_value("counts", "Not available.")]
            ]),
            ("2. Domain & Hosting Information", [
                ["Domain", get_value("domain", "No domain/hosting metadata available.")],
                ["Registrar / WHOIS", get_value("whois", "No public ownership (WHOIS) details were found.")],
                ["Hosting Country", get_value("country", "Hosting country not specified.")],
                ["ASN / Network", get_value("asn", "Network/ASN not reported.")]
            ]),
            ("3. DNS Records & Network Artifacts", [
                ["DNS Records", get_value("dns", "No DNS records were reported for this link.")],
                ["IP Address candidates", get_value("ips", "No IP candidates available.")]
            ]),
            ("4. Static Content Inspection", [
                ["HTML Title", get_value("html_title", "No static content inspection details available.")],
                ["Detected Scripts / Links", get_value("scripts", "No scripts/resources reported.")],
                ["Embedded Resources / Tags", get_value("resources", "No notable embedded resources.")]
            ]),
            ("5. Dynamic Behavioral Analysis", [
                ["Redirect Chain", get_value("redirects", "Not reported.")],
                ["Downloads Attempted", get_value("downloads", "None.")],
                ["Execution Behavior", get_value("execution", "No suspicious behavior detected.")]
            ]),
            ("6. Connections & Relationships", [
                ["Linked URLs / Files", get_value("linked", "None found.")],
                ["Communicating Files", get_value("files", "None found.")],
                ["Contacted Domains", get_value("domains", "None found.")]
            ]),
            ("7. SSL/TLS Certificate Information", [
                ["Issuer", get_value("cert_issuer", "Not available.")],
                ["Subject", get_value("cert_subject", "Not available.")],
                ["Validity", get_value("cert_validity", "Not available.")]
            ]),
            ("8. Antivirus / Engine Detections", [
                ["Last Analysis Stats", get_value("av_stats", "No engine detection stats available.")],
                ["Malicious Engines", get_value("av_malicious", "None reported.")]
            ]),
            ("9. Heuristic & Machine Learning Scoring", [
                ["ML/Heuristic Verdict", get_value("ml_verdict", "No ML verdict provided.")],
                ["Heuristic Tags", get_value("ml_tags", "None")]
            ]),
            ("10. Historical & Community Data", [
                ["Community Votes", get_value("community", "No community votes.")],
                ["First Submission Date", get_value("first_seen", "Unknown")],
                ["Last Analysis Date", get_value("last_seen", "Unknown")]
            ])
        ]

        # Render sections as title + table
        for title, rows in sections:
            story.append(Paragraph(f"<b>{title}</b>", heading_style))
            story.append(_make_section_table(title, rows))
            story.append(Spacer(1, 12))

    # Footer note
    story.append(Spacer(1, 12))
    story.append(Paragraph("Generated by VirusLens — Cyber Threat Analyzer", normal_style))

    doc.build(story)
    pdf_bytes = buf.getvalue()
    buf.close()
    return pdf_bytes

def process_rows(items):
    out = []
    prog = st.progress(0)
    for i, row in enumerate(items, start=1):
        ioc = row.get("input", "").strip()
        t = row.get("type") or detect_ioc_type(ioc)
        if not ioc:
            out.append({"input": "", "type": t, "overall_risk": "N/A", "engines": []})
            continue
        try:
            res = aggregate_scan(ioc, t)
            out_entry = {"input": ioc, "type": res["type"], "overall_risk": res["overall_risk"], "engines": res["engines"]}
            out.append(out_entry)
            _record_bulk_history(res)
        except Exception as e:
            out.append({"input": ioc, "type": t, "overall_risk": f"error: {e}", "engines": []})
        prog.progress(min(i / len(items), 1.0))
    return out

if run_csv and up is not None:
    try:
        df = pd.read_csv(up)
        if "input" not in df.columns:
            st.error("CSV must contain a column named 'input'. Optional column: 'type'.")
        else:
            rows = [{"input": str(r["input"]), "type": (str(r["type"]) if "type" in df.columns else "").strip() or None} for _, r in df.iterrows()]
            with st.spinner("Processing CSV…"):
                results = process_rows(rows)
            # Show summary table
            show = pd.DataFrame([{"input": r["input"], "type": r["type"], "overall": r["overall_risk"]} for r in results])
            st.dataframe(show, use_container_width=True)
            # Generate and download PDF results
            with st.spinner("Generating PDF report…"):
                pdf_bytes = build_bulk_pdf_bytes(results)
            st.success(f"PDF report generated for {len(results)} scan(s)")
            st.download_button("📥 Download Report PDF", data=pdf_bytes, file_name="bulk_scan_report.pdf", mime="application/pdf")
    except Exception as e:
        st.error(f"Failed to process: {e}")
        import traceback
        st.exception()

if run_txt and txt.strip():
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    rows = [{"input": ln, "type": detect_ioc_type(ln)} for ln in lines]
    with st.spinner("Processing list…"):
        results = process_rows(rows)
    show = pd.DataFrame([{"input": r["input"], "type": r["type"], "overall": r["overall_risk"]} for r in results])
    st.dataframe(show, use_container_width=True)
    # Generate and download PDF results
    with st.spinner("Generating PDF report…"):
        pdf_bytes = build_bulk_pdf_bytes(results)
    st.success(f"PDF report generated for {len(results)} scan(s)")
    st.download_button("📥 Download Report PDF", data=pdf_bytes, file_name="bulk_scan_report.pdf", mime="application/pdf")
