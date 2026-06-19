import sys
import os
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from database import get_db
from models.audit import AuditLog
from models.incident import Incident
from models.user import User
from models.post import Post
from schemas.audit import AuditLogResponse
from middleware.security import get_admin_user, get_current_user
from threat_engine import ThreatEngine
from typing import List, Dict
from datetime import datetime, timedelta
import io

router = APIRouter(prefix="/api/admin", tags=["admin"])

@router.get("/dashboard/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    """
    Returns high-level security stats:
    Total threats (non-NONE levels), active users (users logged in or registered),
    IP address risk levels, request counts, and distribution.
    """
    # Total threats count
    total_threats = db.query(AuditLog).filter(AuditLog.threat_level != "NONE").count()
    
    # Unique active users
    active_users = db.query(User).count()
    
    # Active blocks (calculated from logs or memory)
    active_blocked_ips = ThreatEngine.get_active_blocked_ips()
    blocked_count = len(active_blocked_ips)
    
    # Risk Distribution: Pie stats
    none_risk = db.query(AuditLog).filter(AuditLog.threat_level == "NONE").count()
    low_risk = db.query(AuditLog).filter(AuditLog.threat_level == "LOW").count()
    med_risk = db.query(AuditLog).filter(AuditLog.threat_level == "MEDIUM").count()
    high_risk = db.query(AuditLog).filter(AuditLog.threat_level == "HIGH").count()
    
    # Threat types: Bar stats
    sqli_count = db.query(AuditLog).filter(AuditLog.threat_type == "SQL_INJECTION").count()
    brute_count = db.query(AuditLog).filter(AuditLog.threat_type == "BRUTE_FORCE").count()
    bola_count = db.query(AuditLog).filter(AuditLog.threat_type == "BOLA").count()
    spam_count = db.query(AuditLog).filter(AuditLog.threat_type == "SPAM").count()
    rate_count = db.query(AuditLog).filter(AuditLog.threat_type == "RATE_LIMIT").count()

    recent_spam_logs = db.query(AuditLog).filter(AuditLog.threat_type == "SPAM").order_by(AuditLog.timestamp.desc()).limit(5).all()

    # Recent activity
    recent_logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(15).all()
    recent_logs_serialized = []
    for log in recent_logs:
        recent_logs_serialized.append({
            "id": log.id,
            "username": log.username or "Anonymous",
            "endpoint": log.endpoint,
            "action": log.action,
            "ip_address": log.ip_address,
            "method": log.method,
            "threat_level": log.threat_level,
            "threat_type": log.threat_type,
            "status_code": log.status_code,
            "security_tag": log.security_tag,
            "timestamp": log.timestamp.isoformat()
        })

    recent_spam_serialized = []
    for log in recent_spam_logs:
        recent_spam_serialized.append({
            "id": log.id,
            "username": log.username or "Anonymous",
            "endpoint": log.endpoint,
            "action": log.action,
            "ip_address": log.ip_address,
            "method": log.method,
            "threat_level": log.threat_level,
            "threat_type": log.threat_type,
            "status_code": log.status_code,
            "security_tag": log.security_tag,
            "timestamp": log.timestamp.isoformat()
        })
        
    recent_incidents = db.query(Incident).order_by(Incident.timestamp.desc()).limit(10).all()
    recent_incidents_serialized = []
    for incident in recent_incidents:
        recent_incidents_serialized.append({
            "incident_id": incident.incident_id,
            "type": incident.type,
            "severity": incident.severity,
            "ip_address": incident.ip_address,
            "user_id": incident.user_id,
            "username": incident.username,
            "route": incident.route,
            "payload": incident.payload,
            "response_action": incident.response_action,
            "status": incident.status,
            "timestamp": incident.timestamp.isoformat()
        })

    return {
        "stats": {
            "total_threats": total_threats,
            "active_users": active_users,
            "blocked_ips": blocked_count,
            "total_requests": db.query(AuditLog).count(),
            "recorded_incidents": db.query(Incident).count()
        },
        "active_blocked_ips": active_blocked_ips,
        "risk_distribution": {
            "NONE": none_risk,
            "LOW": low_risk,
            "MEDIUM": med_risk,
            "HIGH": high_risk
        },
        "threat_types": {
            "SQL_INJECTION": sqli_count,
            "BRUTE_FORCE": brute_count,
            "BOLA": bola_count,
            "SPAM": spam_count,
            "RATE_LIMIT": rate_count
        },
        "recent_logs": recent_logs_serialized,
        "recent_spam_logs": recent_spam_serialized,
        "recent_incidents": recent_incidents_serialized
    }

@router.get("/audit-logs", response_model=List[AuditLogResponse])
def get_audit_logs(
    limit: int = 100,
    threat_level: str = None,
    db: Session = Depends(get_db)
):
    """
    Returns full audit logs list, filterable by threat level.
    """
    query = db.query(AuditLog)
    if threat_level and threat_level != "ALL":
        query = query.filter(AuditLog.threat_level == threat_level)
    return query.order_by(AuditLog.timestamp.desc()).limit(limit).all()

@router.get("/incidents")
def list_incidents(
    limit: int = 100,
    severity: str = None,
    db: Session = Depends(get_db)
):
    query = db.query(Incident)
    if severity and severity != "ALL":
        query = query.filter(Incident.severity == severity)
    return query.order_by(Incident.timestamp.desc()).limit(limit).all()

@router.get("/report/export")
def generate_report(format: str = "html", db: Session = Depends(get_db)):
    """
    Generates a PDF or beautiful HTML security report detailing
    top high-risk profiles, targeted endpoints, and security trends.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Fetch core details for report
    total_requests = db.query(AuditLog).count()
    total_threats = db.query(AuditLog).filter(AuditLog.threat_level != "NONE").count()
    high_threats = db.query(AuditLog).filter(AuditLog.threat_level == "HIGH").count()
    med_threats = db.query(AuditLog).filter(AuditLog.threat_level == "MEDIUM").count()
    low_threats = db.query(AuditLog).filter(AuditLog.threat_level == "LOW").count()
    
    # Top target endpoints
    top_endpoints = db.query(
        AuditLog.endpoint, func.count(AuditLog.id).label("count")
    ).filter(AuditLog.threat_level != "NONE").group_by(AuditLog.endpoint).order_by(func.count(AuditLog.id).desc()).limit(5).all()
    
    # Most targeted users/IPs
    top_attackers = db.query(
        AuditLog.ip_address, func.count(AuditLog.id).label("count")
    ).filter(AuditLog.threat_level != "NONE").group_by(AuditLog.ip_address).order_by(func.count(AuditLog.id).desc()).limit(5).all()

    # Generate HTML content
    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>SafeConnect Security Forensic Report</title>
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                color: #e2e8f0;
                background-color: #0f172a;
                margin: 0;
                padding: 40px;
            }}
            .container {{
                max-width: 900px;
                margin: 0 auto;
                background: #1e293b;
                padding: 40px;
                border-radius: 12px;
                box-shadow: 0 10px 25px rgba(0,0,0,0.5);
                border: 1px solid #334155;
            }}
            .header {{
                border-bottom: 2px solid #3b82f6;
                padding-bottom: 20px;
                margin-bottom: 30px;
                text-align: center;
            }}
            .header h1 {{
                margin: 0;
                color: #3b82f6;
                font-size: 28px;
            }}
            .header p {{
                color: #94a3b8;
                margin: 5px 0 0 0;
            }}
            .grid {{
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 15px;
                margin-bottom: 30px;
            }}
            .card {{
                background: #0f172a;
                padding: 15px;
                border-radius: 8px;
                text-align: center;
                border: 1px solid #1e293b;
            }}
            .card .number {{
                font-size: 24px;
                font-weight: bold;
                color: #f1f5f9;
            }}
            .card .label {{
                font-size: 12px;
                color: #94a3b8;
                margin-top: 5px;
                text-transform: uppercase;
            }}
            .card.high {{ border-left: 4px solid #ef4444; }}
            .card.med {{ border-left: 4px solid #f59e0b; }}
            .card.low {{ border-left: 4px solid #3b82f6; }}
            h2 {{
                color: #f1f5f9;
                font-size: 20px;
                border-bottom: 1px solid #334155;
                padding-bottom: 8px;
                margin-top: 30px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 10px;
            }}
            th, td {{
                padding: 10px;
                text-align: left;
                border-bottom: 1px solid #334155;
            }}
            th {{
                background-color: #0f172a;
                color: #94a3b8;
                font-size: 13px;
                text-transform: uppercase;
            }}
            td {{
                font-size: 14px;
            }}
            .badge {{
                display: inline-block;
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 11px;
                font-weight: bold;
            }}
            .badge-high {{ background-color: #7f1d1d; color: #fecaca; }}
            .badge-med {{ background-color: #78350f; color: #fef3c7; }}
            .badge-low {{ background-color: #1e3a8a; color: #dbeafe; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>SafeConnect Security Forensic Report</h1>
                <p>Generated on: {now_str} UTC</p>
            </div>
            
            <div class="grid">
                <div class="card">
                    <div class="number">{total_requests}</div>
                    <div class="label">Total Requests</div>
                </div>
                <div class="card high">
                    <div class="number">{high_threats}</div>
                    <div class="label">High Threats</div>
                </div>
                <div class="card med">
                    <div class="number">{med_threats}</div>
                    <div class="label">Medium Threats</div>
                </div>
                <div class="card low">
                    <div class="number">{low_threats}</div>
                    <div class="label">Low Threats</div>
                </div>
            </div>
            
            <h2>Threat Distribution</h2>
            <p>Total security incidents captured in current monitoring session: <strong>{total_threats}</strong></p>
            
            <h2>Top Target Endpoints</h2>
            <table>
                <thead>
                    <tr>
                        <th>Endpoint Path</th>
                        <th>Incident Count</th>
                    </tr>
                </thead>
                <tbody>
    """
    for ep, count in top_endpoints:
        html_content += f"""
                    <tr>
                        <td><code>{ep}</code></td>
                        <td>{count}</td>
                    </tr>
        """
    if not top_endpoints:
        html_content += "<tr><td colspan='2'>No threat activity recorded yet.</td></tr>"

    html_content += """
                </tbody>
            </table>
            
            <h2>Top Suspicious IPs (Attack Vectors)</h2>
            <table>
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Incident Count</th>
                    </tr>
                </thead>
                <tbody>
    """
    for ip, count in top_attackers:
        html_content += f"""
                    <tr>
                        <td><code>{ip}</code></td>
                        <td>{count}</td>
                    </tr>
        """
    if not top_attackers:
        html_content += "<tr><td colspan='2'>No threat activity recorded yet.</td></tr>"

    html_content += """
                </tbody>
            </table>
            
            <p style="margin-top: 40px; text-align: center; color: #64748b; font-size: 12px;">
                SafeConnect Security Engine © 2026. All rights reserved.
            </p>
        </div>
    </body>
    </html>
    """

    if format.lower() == "pdf":
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table as RLTable, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib import colors
            
            buffer = io.BytesIO()
            doc = SimpleDocTemplate(
                buffer,
                pagesize=letter,
                rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40
            )
            
            styles = getSampleStyleSheet()
            
            # Custom dark styles matching application aesthetics
            title_style = ParagraphStyle(
                'ReportTitle',
                parent=styles['Heading1'],
                fontSize=24,
                textColor=colors.HexColor('#3b82f6'),
                alignment=1, # Center
                spaceAfter=10
            )
            sub_style = ParagraphStyle(
                'ReportSub',
                parent=styles['Normal'],
                fontSize=10,
                textColor=colors.HexColor('#94a3b8'),
                alignment=1,
                spaceAfter=30
            )
            h2_style = ParagraphStyle(
                'SectionHeader',
                parent=styles['Heading2'],
                fontSize=14,
                textColor=colors.HexColor('#f1f5f9'),
                spaceBefore=15,
                spaceAfter=8,
                borderWidth=1,
                borderColor=colors.HexColor('#334155')
            )
            body_style = ParagraphStyle(
                'ReportBody',
                parent=styles['Normal'],
                fontSize=10,
                textColor=colors.HexColor('#e2e8f0'),
                spaceAfter=10
            )
            
            elements = []
            elements.append(Paragraph("SafeConnect Security Forensic Report", title_style))
            elements.append(Paragraph(f"Generated on: {now_str} UTC", sub_style))
            
            elements.append(Paragraph("Executive Threat Summary", h2_style))
            summary_text = (
                f"During the current tracking window, the SafeConnect gateway monitored "
                f"<b>{total_requests}</b> requests, detecting <b>{total_threats}</b> security threats.<br/>"
                f"• High Threats: {high_threats}<br/>"
                f"• Medium Threats: {med_threats}<br/>"
                f"• Low Threats: {low_threats}"
            )
            elements.append(Paragraph(summary_text, body_style))
            elements.append(Spacer(1, 15))
            
            # Endpoints Table
            elements.append(Paragraph("Top Targeted Endpoints", h2_style))
            table_data = [["Endpoint", "Incident Count"]]
            for ep, count in top_endpoints:
                table_data.append([ep, str(count)])
            if len(table_data) == 1:
                table_data.append(["No threat activity recorded yet.", "0"])
                
            t = RLTable(table_data, colWidths=[400, 100])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#94a3b8')),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('BOTTOMPADDING', (0,0), (-1,0), 6),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#334155')),
                ('TEXTCOLOR', (0,1), (-1,-1), colors.HexColor('#e2e8f0')),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('FONTSIZE', (0,0), (-1,0), 10),
            ]))
            elements.append(t)
            
            doc.build(elements)
            pdf_bytes = buffer.getvalue()
            buffer.close()
            
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=safeconnect_security_report.pdf"}
            )
        except Exception as e:
            # Fallback to HTML if reportlab is missing or throws error
            return Response(
                content=f"<html><body><h1>PDF Generation Error</h1><p>{str(e)}</p><p>Please query format=html instead.</p></body></html>",
                media_type="text/html"
            )

    return Response(
        content=html_content,
        media_type="text/html",
        headers={"Content-Disposition": f"inline; filename=safeconnect_security_report.html"}
    )
