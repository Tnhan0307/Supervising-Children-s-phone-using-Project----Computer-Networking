"""Tạo PDF từ cùng dữ liệu đã giới hạn quyền của trang báo cáo."""
from functools import lru_cache
from io import BytesIO
from itertools import zip_longest
import os
from pathlib import Path
from xml.sax.saxutils import escape

from fastapi import HTTPException
from fastapi.responses import Response

from shared.models import ActivityReport


@lru_cache(maxsize=1)
def report_font():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    candidates = [
        os.environ.get("OGK_PDF_FONT"),
        fonts / "segoeui.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
    ]
    for font_path in candidates:
        if font_path and Path(font_path).is_file():
            pdfmetrics.registerFont(TTFont("OpenGuardReport", str(font_path)))
            return "OpenGuardReport"
    raise HTTPException(503, "Thiếu font tiếng Việt. Cấu hình OGK_PDF_FONT tới file TTF.")


def render_report_pdf(report: ActivityReport, name: str, *, demo: bool):
    from reportlab.graphics.shapes import Drawing, Line, Rect, String
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font = report_font()
    burgundy = colors.HexColor("#800020")
    cream = colors.HexColor("#F5F0E8")
    ink = colors.HexColor("#282326")
    muted = colors.HexColor("#625555")
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=40, rightMargin=40,
                            topMargin=42, bottomMargin=48, title="OpenGuard Kids")
    normal = ParagraphStyle("normal", fontName=font, fontSize=10, leading=15, textColor=ink)
    heading = ParagraphStyle("heading", parent=normal, fontSize=15, leading=21,
                             spaceBefore=12, spaceAfter=6, textColor=burgundy, keepWithNext=True)
    title = ParagraphStyle("title", parent=heading, fontSize=25, leading=31, spaceBefore=0)

    def duration(seconds):
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        parts = [f"{value} {unit}" for value, unit in ((hours, "giờ"), (minutes, "phút"), (seconds, "giây")) if value]
        return " ".join(parts) or "0 phút"

    def row_table(columns, rows, widths):
        styled = Table([columns] + [
            [Paragraph(escape(str(value)), normal) for value in row]
            for row in rows
        ], colWidths=widths, repeatRows=1, hAlign="LEFT")
        styled.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("BACKGROUND", (0, 0), (-1, 0), burgundy),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [cream, colors.white]),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        return styled

    start, end = report.days[0].day, report.days[-1].day
    total = sum(day.active_sec for day in report.days)
    blocked = sum(day.blocked_count for day in report.days)
    story = [
        Paragraph("OpenGuard Kids" + (" · Dữ liệu mô phỏng" if demo else ""), normal),
        Paragraph("Báo cáo hoạt động", title),
        Paragraph(f"{escape(name)} · {start:%d/%m/%Y} đến {end:%d/%m/%Y} · {escape(report.timezone)}", normal),
        Spacer(1, 12),
        Paragraph(f"Đã sử dụng {duration(total)} · {blocked} lượt ngăn chặn", normal),
        Paragraph("Thời gian theo ngày", heading),
    ]
    chart = Drawing(490, 122)
    chart.add(Line(15, 22, 480, 22, strokeColor=muted))
    gap = 462 / len(report.days)
    max_seconds = max(1, *(day.active_sec for day in report.days))
    label_step = max(1, (len(report.days) + 8) // 9)
    for index, day in enumerate(report.days):
        x = 17 + index * gap
        width = min(gap * 0.65, 34)
        if day.active_sec:
            chart.add(Rect(x, 23, width, 82 * day.active_sec / max_seconds,
                           strokeColor=None, fillColor=burgundy))
        if index % label_step == 0:
            chart.add(String(x, 7, f"{day.day:%d/%m}", fontName=font, fontSize=8, fillColor=muted))
    story.extend([
        chart,
        row_table(["Ngày", "Thời gian sử dụng", "Lượt ngăn chặn"],
                  [(f"{day.day:%d/%m/%Y}", duration(day.active_sec), day.blocked_count)
                   for day in report.days], [165, 190, 135]),
    ])
    story.append(Paragraph("Ứng dụng và tên miền nhiều nhất", heading))
    apps = [(app.subject, duration(app.duration_sec)) for app in report.top_apps]
    domains = [(domain.subject, domain.query_count) for domain in report.top_domains]
    if apps or domains:
        story.append(row_table(
            ["Ứng dụng", "Thời lượng", "Tên miền", "Lượt truy vấn"],
            [app + domain for app, domain in zip_longest(apps, domains, fillvalue=("", ""))],
            [130, 105, 168, 87],
        ))
    else:
        story.append(Paragraph("Chưa có dữ liệu ứng dụng hoặc tên miền.", normal))

    def page_footer(canvas, document):
        canvas.setStrokeColor(burgundy)
        canvas.line(40, 39, A4[0] - 40, 39)
        canvas.setFont(font, 9)
        canvas.setFillColor(muted)
        canvas.drawString(40, 25, "OpenGuard Kids")
        canvas.drawRightString(A4[0] - 40, 25, f"Trang {document.page}")

    doc.build(story, onFirstPage=page_footer, onLaterPages=page_footer)
    return output.getvalue()


def report_pdf_response(report: ActivityReport, name: str, *, demo: bool = False):
    filename = f"openguard-{report.days[0].day}-{report.days[-1].day}.pdf"
    return Response(render_report_pdf(report, name, demo=demo), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "Cache-Control": "private, no-store",
                             "X-Content-Type-Options": "nosniff"})
