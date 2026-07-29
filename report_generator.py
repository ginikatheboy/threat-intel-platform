import json
import os
import time
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from dotenv import load_dotenv
from loguru import logger
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT

load_dotenv()

ES_HOST = os.getenv("ELASTICSEARCH_HOST")
es = Elasticsearch([ES_HOST])

# ── Palette ──────────────────────────────────────────────────────────────────
NAVY    = colors.HexColor('#0F172A')
TEAL    = colors.HexColor('#1D9E75')
RED     = colors.HexColor('#DC2626')
AMBER   = colors.HexColor('#D97706')
SLATE   = colors.HexColor('#475569')
LGRAY   = colors.HexColor('#F1F5F9')
MID     = colors.HexColor('#CBD5E1')
WHITE   = colors.white

W, H = A4
MARGIN = 18 * mm
CW = W - 2 * MARGIN

def S(name, **kw):
    base = dict(fontName='Helvetica', fontSize=10, textColor=NAVY,
                leading=15, spaceAfter=0, spaceBefore=0)
    base.update(kw)
    return ParagraphStyle(name, **base)

def banner(title, subtitle, bg=NAVY):
    content = [
        Paragraph(title, S('bt', fontName='Helvetica-Bold', fontSize=18,
                           textColor=WHITE, alignment=TA_CENTER, leading=24)),
        Spacer(1, 4),
        Paragraph(subtitle, S('bs', fontSize=10, textColor=colors.HexColor('#94A3B8'),
                              alignment=TA_CENTER, leading=14)),
    ]
    t = Table([[content]], colWidths=[CW])
    t.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (-1,-1), bg),
        ('TOPPADDING',    (0,0), (-1,-1), 14),
        ('BOTTOMPADDING', (0,0), (-1,-1), 14),
        ('LEFTPADDING',   (0,0), (-1,-1), 14),
        ('RIGHTPADDING',  (0,0), (-1,-1), 14),
        ('ROUNDEDCORNERS', [8]),
    ]))
    return t

def section_header(text, color=NAVY):
    t = Table([[Paragraph(text, S('sh', fontName='Helvetica-Bold', fontSize=12,
                                  textColor=WHITE, leading=16))]],
              colWidths=[CW])
    t.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (-1,-1), color),
        ('TOPPADDING',    (0,0), (-1,-1), 7),
        ('BOTTOMPADDING', (0,0), (-1,-1), 7),
        ('LEFTPADDING',   (0,0), (-1,-1), 10),
        ('RIGHTPADDING',  (0,0), (-1,-1), 10),
        ('ROUNDEDCORNERS', [4]),
    ]))
    return t

def gap(h=3):
    return Spacer(1, h * mm)

def get_stats():
    """Pull stats from Elasticsearch."""
    try:
        # Total events
        total = es.count(index="cowrie-enriched")["count"]

        # Events by type
        event_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "aggs": {
                "events": {
                    "terms": {"field": "eventid.keyword", "size": 20}
                }
            }
        })

        # Unique attacker IPs
        ip_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "aggs": {
                "unique_ips": {
                    "terms": {"field": "src_ip.keyword", "size": 20}
                }
            }
        })

        # Countries
        country_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "aggs": {
                "countries": {
                    "terms": {"field": "threat_intel.country_code.keyword", "size": 10}
                }
            }
        })

        # ISPs
        isp_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "aggs": {
                "isps": {
                    "terms": {"field": "threat_intel.isp.keyword", "size": 10}
                }
            }
        })

        # Login attempts
        login_failed = es.count(index="cowrie-enriched", body={
            "query": {"term": {"eventid.keyword": "cowrie.login.failed"}}
        })["count"]

        login_success = es.count(index="cowrie-enriched", body={
            "query": {"term": {"eventid.keyword": "cowrie.login.success"}}
        })["count"]

        # Top credentials tried
        creds_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "query": {"term": {"eventid.keyword": "cowrie.login.failed"}},
            "aggs": {
                "usernames": {
                    "terms": {"field": "username.keyword", "size": 10}
                }
            }
        })

        # Commands executed
        commands_agg = es.search(index="cowrie-enriched", body={
            "size": 0,
            "query": {"term": {"eventid.keyword": "cowrie.command.input"}},
            "aggs": {
                "commands": {
                    "terms": {"field": "input.keyword", "size": 10}
                }
            }
        })

        return {
            "total": total,
            "events": event_agg["aggregations"]["events"]["buckets"],
            "unique_ips": ip_agg["aggregations"]["unique_ips"]["buckets"],
            "countries": country_agg["aggregations"]["countries"]["buckets"],
            "isps": isp_agg["aggregations"]["isps"]["buckets"],
            "login_failed": login_failed,
            "login_success": login_success,
            "credentials": creds_agg["aggregations"]["usernames"]["buckets"],
            "commands": commands_agg["aggregations"]["commands"]["buckets"],
        }
    except Exception as e:
        logger.error(f"Failed to get stats: {e}")
        return {}

def generate_report():
    """Generate the PDF threat intelligence report."""
    logger.info("Generating threat intelligence report...")
    stats = get_stats()

    if not stats:
        logger.error("No stats available — is Elasticsearch running?")
        return

    now = datetime.utcnow()
    filename = f"threat_report_{now.strftime('%Y%m%d_%H%M%S')}.pdf"

    doc = SimpleDocTemplate(
        filename,
        pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN,  bottomMargin=MARGIN,
    )

    story = []

    # ── HEADER ────────────────────────────────────────────────────────────────
    story.append(banner(
        "Threat Intelligence Report",
        f"Generated: {now.strftime('%B %d, %Y at %H:%M UTC')}  |  "
        f"Sensor: threat-intel-honeypot  |  Source: Cowrie SSH Honeypot"
    ))
    story.append(gap(5))

    # ── EXECUTIVE SUMMARY ─────────────────────────────────────────────────────
    story.append(section_header("Executive Summary", NAVY))
    story.append(gap(3))

    summary_data = [
        ["Total Events Captured", str(stats.get("total", 0))],
        ["Unique Attacker IPs", str(len(stats.get("unique_ips", [])))],
        ["Login Attempts (Failed)", str(stats.get("login_failed", 0))],
        ["Login Attempts (Succeeded)", str(stats.get("login_success", 0))],
        ["Countries of Origin", str(len(stats.get("countries", [])))],
    ]

    for label, value in summary_data:
        row = Table(
            [[Paragraph(label, S('sl', fontSize=10, textColor=SLATE, leading=14)),
              Paragraph(value, S('sv', fontName='Helvetica-Bold', fontSize=11,
                                  textColor=NAVY, leading=14))]],
            colWidths=[CW * 0.7, CW * 0.3]
        )
        row.setStyle(TableStyle([
            ('BACKGROUND',    (0,0), (-1,-1), LGRAY),
            ('TOPPADDING',    (0,0), (-1,-1), 7),
            ('BOTTOMPADDING', (0,0), (-1,-1), 7),
            ('LEFTPADDING',   (0,0), (-1,-1), 10),
            ('RIGHTPADDING',  (0,0), (-1,-1), 10),
            ('LINEBELOW',     (0,0), (-1,-1), 0.5, MID),
        ]))
        story.append(row)

    story.append(gap(5))

    # ── TOP ATTACKER IPS ──────────────────────────────────────────────────────
    story.append(section_header("Top Attacker IPs", RED))
    story.append(gap(3))

    ip_headers = [
        Paragraph("IP Address", S('th', fontName='Helvetica-Bold', fontSize=9,
                                   textColor=WHITE, leading=12)),
        Paragraph("Hit Count", S('th', fontName='Helvetica-Bold', fontSize=9,
                                  textColor=WHITE, leading=12)),
    ]
    ip_rows = [ip_headers]
    for i, ip in enumerate(stats.get("unique_ips", [])[:10]):
        bg = LGRAY if i % 2 == 0 else WHITE
        ip_rows.append([
            Paragraph(ip["key"], S('td', fontSize=9, textColor=NAVY, leading=12)),
            Paragraph(str(ip["doc_count"]), S('td', fontSize=9,
                                               textColor=NAVY, leading=12)),
        ])

    ip_table = Table(ip_rows, colWidths=[CW * 0.7, CW * 0.3])
    ip_table.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (-1,0), RED),
        ('BACKGROUND',    (0,1), (-1,-1), LGRAY),
        ('ROWBACKGROUNDS',(0,1), (-1,-1), [LGRAY, WHITE]),
        ('GRID',          (0,0), (-1,-1), 0.5, MID),
        ('TOPPADDING',    (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING',   (0,0), (-1,-1), 8),
        ('RIGHTPADDING',  (0,0), (-1,-1), 8),
        ('ROUNDEDCORNERS', [4]),
    ]))
    story.append(ip_table)
    story.append(gap(5))

    # ── COUNTRIES OF ORIGIN ───────────────────────────────────────────────────
    story.append(section_header("Countries of Origin", colors.HexColor('#7C3AED')))
    story.append(gap(3))

    country_headers = [
        Paragraph("Country Code", S('th', fontName='Helvetica-Bold', fontSize=9,
                                     textColor=WHITE, leading=12)),
        Paragraph("Event Count", S('th', fontName='Helvetica-Bold', fontSize=9,
                                    textColor=WHITE, leading=12)),
    ]
    country_rows = [country_headers]
    for i, c in enumerate(stats.get("countries", [])):
        country_rows.append([
            Paragraph(c["key"] or "Unknown", S('td', fontSize=9,
                                                textColor=NAVY, leading=12)),
            Paragraph(str(c["doc_count"]), S('td', fontSize=9,
                                              textColor=NAVY, leading=12)),
        ])

    country_table = Table(country_rows, colWidths=[CW * 0.7, CW * 0.3])
    country_table.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (-1,0), colors.HexColor('#7C3AED')),
        ('ROWBACKGROUNDS',(0,1), (-1,-1), [LGRAY, WHITE]),
        ('GRID',          (0,0), (-1,-1), 0.5, MID),
        ('TOPPADDING',    (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING',   (0,0), (-1,-1), 8),
        ('RIGHTPADDING',  (0,0), (-1,-1), 8),
        ('ROUNDEDCORNERS', [4]),
    ]))
    story.append(country_table)
    story.append(gap(5))

    # ── TOP CREDENTIALS ATTEMPTED ─────────────────────────────────────────────
    if stats.get("credentials"):
        story.append(section_header("Top Usernames Attempted", AMBER))
        story.append(gap(3))

        cred_headers = [
            Paragraph("Username", S('th', fontName='Helvetica-Bold', fontSize=9,
                                     textColor=WHITE, leading=12)),
            Paragraph("Attempts", S('th', fontName='Helvetica-Bold', fontSize=9,
                                     textColor=WHITE, leading=12)),
        ]
        cred_rows = [cred_headers]
        for i, cred in enumerate(stats.get("credentials", [])[:10]):
            cred_rows.append([
                Paragraph(cred["key"], S('td', fontSize=9, textColor=NAVY, leading=12)),
                Paragraph(str(cred["doc_count"]), S('td', fontSize=9,
                                                      textColor=NAVY, leading=12)),
            ])

        cred_table = Table(cred_rows, colWidths=[CW * 0.7, CW * 0.3])
        cred_table.setStyle(TableStyle([
            ('BACKGROUND',    (0,0), (-1,0), AMBER),
            ('ROWBACKGROUNDS',(0,1), (-1,-1), [LGRAY, WHITE]),
            ('GRID',          (0,0), (-1,-1), 0.5, MID),
            ('TOPPADDING',    (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('LEFTPADDING',   (0,0), (-1,-1), 8),
            ('RIGHTPADDING',  (0,0), (-1,-1), 8),
            ('ROUNDEDCORNERS', [4]),
        ]))
        story.append(cred_table)
        story.append(gap(5))

    # ── COMMANDS EXECUTED ─────────────────────────────────────────────────────
    if stats.get("commands"):
        story.append(section_header("Commands Executed by Attackers", TEAL))
        story.append(gap(3))

        cmd_headers = [
            Paragraph("Command", S('th', fontName='Helvetica-Bold', fontSize=9,
                                    textColor=WHITE, leading=12)),
            Paragraph("Count", S('th', fontName='Helvetica-Bold', fontSize=9,
                                  textColor=WHITE, leading=12)),
        ]
        cmd_rows = [cmd_headers]
        for i, cmd in enumerate(stats.get("commands", [])[:10]):
            cmd_rows.append([
                Paragraph(str(cmd["key"])[:80], S('td', fontSize=9,
                                                   textColor=NAVY, leading=12,
                                                   fontName='Courier')),
                Paragraph(str(cmd["doc_count"]), S('td', fontSize=9,
                                                     textColor=NAVY, leading=12)),
            ])

        cmd_table = Table(cmd_rows, colWidths=[CW * 0.7, CW * 0.3])
        cmd_table.setStyle(TableStyle([
            ('BACKGROUND',    (0,0), (-1,0), TEAL),
            ('ROWBACKGROUNDS',(0,1), (-1,-1), [LGRAY, WHITE]),
            ('GRID',          (0,0), (-1,-1), 0.5, MID),
            ('TOPPADDING',    (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('LEFTPADDING',   (0,0), (-1,-1), 8),
            ('RIGHTPADDING',  (0,0), (-1,-1), 8),
            ('ROUNDEDCORNERS', [4]),
        ]))
        story.append(cmd_table)
        story.append(gap(5))

    # ── FOOTER ────────────────────────────────────────────────────────────────
    story.append(HRFlowable(width='100%', thickness=0.5, color=MID,
                             spaceBefore=4*mm, spaceAfter=4*mm))
    story.append(Paragraph(
        f"Threat Intelligence Report  |  Generated by threat-intel-platform  |  "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}",
        S('footer', fontSize=8, textColor=MID, alignment=TA_CENTER, leading=12)
    ))

    doc.build(story)
    logger.info(f"Report saved: {filename}")
    return filename

if __name__ == "__main__":
    filename = generate_report()
    if filename:
        print(f"\nReport generated: {filename}")
