"""Sentinel-branded PDF reports with measured metrics and explicit source provenance."""
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

NAVY = colors.HexColor('#040710')
CYAN = colors.HexColor('#007B8D')
LIGHT = colors.HexColor('#F0F6FA')


def build_report(payload):
    stream = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle('SentinelTitle', fontName='Helvetica-Bold', fontSize=23, leading=27, textColor=NAVY, spaceAfter=8))
    styles.add(ParagraphStyle('SentinelSection', fontName='Helvetica-Bold', fontSize=12, leading=16, textColor=CYAN, spaceBefore=14, spaceAfter=7))
    styles.add(ParagraphStyle('SentinelBody', fontName='Helvetica', fontSize=9, leading=12, textColor=colors.HexColor('#334155'), spaceAfter=5))
    styles.add(ParagraphStyle('Cell', fontName='Helvetica', fontSize=7.5, leading=10, textColor=NAVY))
    styles.add(ParagraphStyle('HeadCell', parent=styles['Cell'], fontName='Helvetica-Bold', textColor=colors.white))
    document = SimpleDocTemplate(stream, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                                 topMargin=24 * mm, bottomMargin=19 * mm,
                                 title='Sentinel IDS - ' + str(payload.get('title', 'Security report')),
                                 author='Sentinel IDS')
    width = A4[0] - 36 * mm
    def text(value, style='SentinelBody'):
        return Paragraph(escape(str(value)), styles[style])
    def table(headers, rows, widths):
        cells = [[text(v, 'HeadCell') for v in headers]] + [[text(v, 'Cell') for v in row] for row in rows]
        element = Table(cells, colWidths=widths, repeatRows=1, hAlign='LEFT')
        element.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), NAVY), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, LIGHT]),
            ('LINEBELOW', (0, 0), (-1, 0), 1.4, CYAN),
            ('LINEBELOW', (0, 1), (-1, -1), .3, colors.HexColor('#D5E0E8')),
            ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))
        return element
    story = [text(payload.get('title', 'Security report'), 'SentinelTitle'),
             text('Report ID: ' + str(payload.get('report_id', '-'))),
             text('Prepared by: ' + str(payload.get('analyst', '-')) + ' | Role: ' + str(payload.get('role', '-'))),
             text('Generated: ' + datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')),
             text('Scope and source', 'SentinelSection'), text(payload.get('scope', 'Local Sentinel IDS application.'))]
    if payload.get('metrics'):
        story.append(text('Measured model comparison', 'SentinelSection'))
        rows = []
        for item in payload['metrics']:
            rows.append([item.get('model', '').upper(), item.get('novelty', ''),
                         f"{item.get('binary_f1', 0):.4f}", f"{item.get('macro_f1', 0):.4f}",
                         f"{item.get('benign_false_positive_rate', 0):.1%}",
                         f"{item.get('unseen_attack_detection_recall', 0) or 0:.1%}"])
        story.append(table(['Model', 'Novelty', 'Binary F1', 'Macro F1', 'Benign FPR', 'Unseen recall'], rows,
                           [width * v for v in [.15, .17, .16, .16, .16, .20]]))
    if payload.get('predictions'):
        story.append(text('Classified traffic', 'SentinelSection'))
        records = payload['predictions']
        story.append(text(f'Showing {min(40, len(records))} of {len(records)} supplied records. Classifier probability is not calibrated hybrid confidence.'))
        rows = [[i + 1, v.get('source_kind', 'upload'), v.get('remote_ip', '-'), v.get('prediction', '-'),
                 f"{v.get('known_model_confidence', v.get('confidence', 0)):.1%}",
                 f"{v.get('anomaly_score', v.get('anomaly', 0)):.4f}"] for i, v in enumerate(records[:40])]
        story.append(table(['#', 'Source', 'Remote IP', 'Prediction', 'Classifier probability', 'Anomaly score'], rows,
                           [width * v for v in [.05, .10, .23, .25, .20, .17]]))
    if payload.get('blocks'):
        story.append(text('Windows response records', 'SentinelSection'))
        rows = [[v.get('ip', ''), v.get('state', ''), str(v.get('reason', ''))[:180]] for v in payload['blocks'][:30]]
        story.append(table(['Remote IP', 'Enforcement state', 'Reason'], rows, [width * .25, width * .2, width * .55]))
    if payload.get('explanation'):
        story.append(text('SHAP explanation', 'SentinelSection'))
        explanation = payload['explanation']
        story.append(text('Explained output: ' + str(explanation.get('explained_output', 'Classifier probability'))))
        rows = [[v['feature'], f"{v['SHAP contribution']:+.5f}"] for v in explanation.get('contributions', [])[:12]]
        if rows:
            story.append(table(['Feature', 'Contribution'], rows, [width * .75, width * .25]))
    story.append(text('Interpretation and limitations', 'SentinelSection'))
    for limitation in payload.get('limitations', []):
        story.append(text('- ' + str(limitation)))
    story.append(text('Source references', 'SentinelSection'))
    for source in payload.get('references', []):
        story.append(text(source))
    def page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 17 * mm, A4[0], 17 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont('Helvetica-Bold', 11)
        canvas.drawString(18 * mm, A4[1] - 11 * mm, 'SENTINEL IDS')
        canvas.setFillColor(colors.HexColor('#00E5FF'))
        canvas.setFont('Helvetica', 8)
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 11 * mm, 'Explainable intrusion detection')
        canvas.setStrokeColor(CYAN)
        canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
        canvas.setFillColor(colors.HexColor('#64748B'))
        canvas.setFont('Helvetica', 7)
        canvas.drawString(18 * mm, 9 * mm, 'Local research framework | Measured evidence and response audit')
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f'Page {doc.page}')
        canvas.restoreState()
    document.build(story, onFirstPage=page, onLaterPages=page)
    return stream.getvalue()
