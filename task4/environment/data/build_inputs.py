from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


DATA_DIR = Path(__file__).parent
SOURCE_FILE = DATA_DIR / "support_tickets_source.txt"
OUTPUT_FILE = DATA_DIR / "support_tickets.pdf"


def build_pdf() -> None:
    source = SOURCE_FILE.read_text(encoding="utf-8")
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(
        str(OUTPUT_FILE),
        pagesize=LETTER,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="Support Ticket Authorization Records",
    )
    story = [
        Paragraph("Support Ticket Authorization Records", styles["Title"]),
        Spacer(1, 12),
    ]

    for block in source.split("\n\n"):
        normalized = escape(block.strip()).replace("\n", "<br/>")
        if normalized:
            story.append(Paragraph(normalized, styles["BodyText"]))
            story.append(Spacer(1, 10))

    document.build(story)


if __name__ == "__main__":
    build_pdf()
