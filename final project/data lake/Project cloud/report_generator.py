"""
Data Lake Architecture Report Generator.

Generates a styled, professional PDF report summarizing data storage
and transformation analysis results. Now supports individual audit logs.
"""
import io
import os
import sqlite3
import json
import html
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak,
)
from crypto_utils import decrypt


_HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(_HERE, 'users.db')

# Brand colours
_BRAND_INDIGO = colors.HexColor('#6366f1')
_BRAND_DARK   = colors.HexColor('#0f172a')
_BRAND_MUTED  = colors.HexColor('#94a3b8')
_RED          = colors.HexColor('#ef4444')
_GREEN        = colors.HexColor('#22c55e')
_WHITE        = colors.white


def _build_styles():
    """Return a dict of custom ParagraphStyles."""
    base = getSampleStyleSheet()
    return {
        'title': ParagraphStyle(
            'ReportTitle', parent=base['Title'],
            fontSize=24, textColor=_BRAND_INDIGO, spaceAfter=6,
        ),
        'subtitle': ParagraphStyle(
            'ReportSubtitle', parent=base['Normal'],
            fontSize=11, textColor=_BRAND_MUTED, spaceAfter=20,
        ),
        'heading': ParagraphStyle(
            'SectionHead', parent=base['Heading2'],
            fontSize=14, textColor=_BRAND_DARK, spaceBefore=18, spaceAfter=8,
        ),
        'body': ParagraphStyle(
            'BodyText', parent=base['Normal'],
            fontSize=10, textColor=_BRAND_DARK, leading=14,
        ),
        'small': ParagraphStyle(
            'SmallText', parent=base['Normal'],
            fontSize=8, textColor=_BRAND_MUTED,
        ),
    }


def _fetch_data(audit_id: int = None, user_id: int = None):
    """Pull records from the database and return aggregated stats or a single audit entry."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    if audit_id:
        # Fetch one specific audit item from audit_history
        c.execute('''SELECT id, subject, from_email, is_suspicious, threat_type, audit_date 
                     FROM audit_history WHERE id = ?''', (audit_id,))
        row = c.fetchone()
        conn.close()
        
        if not row: return None
        
        is_attack = bool(row[3])
        return {
            'records': [{
                'id': f"A-{row[0]}",
                'filename': row[1], # Subject
                'prediction': 'Attack' if is_attack else 'Normal',
                'confidence': 100.0,
                'uploaded_by': 'System Analytics',
                'uploaded_at': row[5],
                'is_attack': is_attack,
                'subtype': row[4] or 'N/A',
                'source': 'Log Forensics',
                'from_email': row[2]
            }],
            'total': 1,
            'total_attacks': 1 if is_attack else 0,
            'total_normal': 0 if is_attack else 1,
            'attack_types': {row[4] or 'Suspicious': 1} if is_attack else {},
            'is_single': True
        }

    if user_id:
        c.execute('''SELECT username FROM users WHERE id = ?''', (user_id,))
        uname_row = c.fetchone()
        filter_uname = uname_row[0] if uname_row else None
        
        c.execute('''SELECT id, filename, file_content, file_link, prediction,
                            confidence, uploaded_by, uploaded_at, is_anomaly,
                            result_id, storage_path, details
                     FROM files WHERE uploaded_by = ? ORDER BY uploaded_at DESC''', (filter_uname,))
    else:
        c.execute('''SELECT id, filename, file_content, file_link, prediction,
                            confidence, uploaded_by, uploaded_at, is_anomaly,
                            result_id, storage_path, details
                     FROM files ORDER BY uploaded_at DESC''')
    rows = c.fetchall()
    conn.close()

    records = []
    attack_types = {}
    total_attacks = 0
    total_normal = 0

    for row in rows:
        row = list(row)
        # decrypt sensitive columns
        row[1] = decrypt(row[1])  # filename
        row[2] = decrypt(row[2])  # content
        row[3] = decrypt(row[3])  # link
        if row[11]:
            row[11] = decrypt(row[11])  # details json

        is_attack = bool(row[8])
        if is_attack:
            total_attacks += 1
        else:
            total_normal += 1

        details = {}
        if row[11]:
            try:
                details = json.loads(row[11])
            except Exception:
                pass

        subtype = details.get('subtype', 'Unknown')
        if is_attack:
            attack_types[subtype] = attack_types.get(subtype, 0) + 1

        records.append({
            'id': row[0],
            'filename': row[1],
            'prediction': row[4],
            'confidence': round((row[5] or 0) * 100, 1),
            'uploaded_by': row[6],
            'uploaded_at': row[7],
            'is_attack': is_attack,
            'subtype': subtype,
            'source': 'Manual Upload'
        })

    # Fetch Audit History (Log Scans)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    if user_id:
        c.execute('SELECT id, subject, from_email, is_suspicious, threat_type, audit_date FROM audit_history WHERE user_id = ? ORDER BY audit_date DESC LIMIT 100', (user_id,))
    else:
        c.execute('SELECT id, subject, from_email, is_suspicious, threat_type, audit_date FROM audit_history ORDER BY audit_date DESC LIMIT 100')
    audit_rows = c.fetchall()
    conn.close()

    for row in audit_rows:
        is_attack = bool(row[3])
        if is_attack:
            total_attacks += 1
            subtype = row[4] or 'Suspicious'
            attack_types[subtype] = attack_types.get(subtype, 0) + 1
        else:
            total_normal += 1
        
        records.append({
            'id': f"L-{row[0]}",
            'filename': row[1][:30], # Log snippet
            'prediction': 'Attack' if is_attack else 'Normal',
            'confidence': 100.0 if is_attack else 99.0,
            'uploaded_by': 'System Analytics',
            'uploaded_at': row[5],
            'is_attack': is_attack,
            'subtype': row[4] or 'N/A',
            'source': 'Log Forensics',
            'from_email': row[2]
        })

    return {
        'records': records,
        'total': len(records),
        'total_attacks': total_attacks,
        'total_normal': total_normal,
        'attack_types': dict(sorted(attack_types.items(), key=lambda x: -x[1])),
    }


def generate_pdf(analyst_name: str = 'Security Analyst', audit_id: int = None, user_id: int = None) -> bytes:
    """Generate a threat‐intelligence PDF and return raw bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=25*mm, bottomMargin=20*mm,
    )
    styles = _build_styles()
    story = []
    data = _fetch_data(audit_id, user_id)
    if not data: return b""
    
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # Title page
    report_title = '📊 Data Lake Architecture Report' if not audit_id else f"📊 Deep Intelligence Audit: {data['records'][0]['id']}"
    story.append(Spacer(1, 40))
    story.append(Paragraph(report_title, styles['title']))
    story.append(Paragraph(
        f'Generated on {now} by <b>{analyst_name}</b>', styles['subtitle'],
    ))
    story.append(HRFlowable(
        width='100%', thickness=1, color=_BRAND_INDIGO, spaceAfter=20,
    ))

    # ── Executive summary ──────────────────────────────────────
    story.append(Paragraph('Intelligence Overview' if audit_id else 'Executive Summary', styles['heading']))
    pct = round(data['total_attacks'] / max(data['total'], 1) * 100, 1)
    
    if audit_id:
        rec = data['records'][0]
        status_color = '#ef4444' if rec['is_attack'] else '#22c55e'
        safe_subject = html.escape(rec['filename'])
        safe_email = html.escape(rec.get('from_email', 'Unknown'))
        
        summary_text = (
            f"This specialized report isolates a single threat telemetry entry identified as <b>{rec['id']}</b>. "
            f"Subject: <b>\"{safe_subject}\"</b>. Originator: <b>{safe_email}</b>.<br/>"
            f"The behavioral analysis engine has validated this entry as: <font color='{status_color}'><b>{rec['prediction'].upper()}</b></font>."
        )
    else:
        summary_text = (
            f"The data lake system has processed <b>{data['total']}</b> records. "
            f"Of these, <b>{data['total_attacks']}</b> ({pct}%) were flagged as "
            f"<font color='#ef4444'>anomaly/threat</font> and "
            f"<b>{data['total_normal']}</b> ({round(100 - pct, 1)}%) as "
            f"<font color='#22c55e'>normal</font> activity."
        )
    story.append(Paragraph(summary_text, styles['body']))
    story.append(Spacer(1, 14))

    # Summary table
    summary_table_data = [
        ['Metric', 'Value'],
        ['Total Records Processed', str(data['total'])],
        ['Anomalies Detected', str(data['total_attacks'])],
        ['Clean Records', str(data['total_normal'])],
        ['Anomaly Rate', f'{pct}%'],
        ['Unique Incident Types', str(len(data['attack_types']))],
    ]
    t = Table(summary_table_data, colWidths=[200, 200])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), _BRAND_INDIGO),
        ('TEXTCOLOR', (0, 0), (-1, 0), _WHITE),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
        ('TOPPADDING', (0, 0), (-1, 0), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, _BRAND_MUTED),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f8fafc'), _WHITE]),
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    # ── Recent detections (last 25) ────────────────────────────
    if not audit_id:
        story.append(Paragraph('Recent Intelligence Detections', styles['heading']))
        det_table = [['#', 'Source', 'Prediction', 'Type', 'Analyst', 'Time']]
        for i, rec in enumerate(data['records'][:25], 1):
            det_table.append([
                str(i),
                rec['source'],
                rec['prediction'],
                rec['subtype'][:30],
                rec['uploaded_by'],
                (rec['uploaded_at'] or '')[:19],
            ])
        t3 = Table(det_table, colWidths=[25, 100, 65, 100, 80, 110])
        t3.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), _BRAND_DARK),
            ('TEXTCOLOR', (0, 0), (-1, 0), _WHITE),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('TOPPADDING', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.4, _BRAND_MUTED),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f1f5f9'), _WHITE]),
        ]))
        story.append(t3)
        story.append(Spacer(1, 24))

    # ── Recommendations ────────────────────────────────────────
    story.append(Paragraph('Recommendations', styles['heading']))
    recs = []
    if data['attack_types'].get('sql_injection', 0):
        recs.append('• Implement parameterised queries and input validation on all database interfaces.')
    if data['attack_types'].get('phishing', 0):
        recs.append('• Deploy email authentication (SPF/DKIM/DMARC) and user phishing training.')
    if data['attack_types'].get('malware_ransomware', 0) or data['attack_types'].get('malware', 0):
        recs.append('• Ensure endpoint protection is active and backups follow the 3-2-1 rule.')
    if not recs:
        recs.append('• Continue monitoring — no high-priority recommendations at this time.')

    for rec in recs:
        story.append(Paragraph(rec, styles['body']))
    story.append(Spacer(1, 20))

    # ── Footer ─────────────────────────────────────────────────
    story.append(HRFlowable(width='100%', thickness=0.5, color=_BRAND_MUTED))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        'This specialized report was generated by the Data Lake Architecture '
        'Storage & Transformation Hub. Data integrity is ensured by AES-GCM encryption.',
        styles['small'],
    ))

    doc.build(story)
    return buf.getvalue()
