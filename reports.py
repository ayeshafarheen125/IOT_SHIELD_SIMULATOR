import pandas as pd
from fpdf import FPDF
from database import db

def events():
    return pd.read_sql("SELECT time,device,event,severity,detail FROM events ORDER BY rowid", db)

def export():
    df = events()
    # stop spreadsheet programs from treating network text as a formula
    safe = df.apply(lambda col: col.map(lambda v: "'" + v if str(v).startswith(("=", "+", "-", "@")) else v))
    safe.to_csv("security_report.csv", index=False)
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=14)
    pdf.cell(0, 10, "IoTShield Security Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=8)
    for r in df.itertuples():
        line = f"{r.time} | {r.severity} | {r.device} | {r.event} | {r.detail}"
        pdf.multi_cell(0, 5, line.encode("latin-1", "replace").decode("latin-1"),
                       new_x="LMARGIN", new_y="NEXT")
    pdf.output("security_report.pdf")
    return ["security_report.csv", "security_report.pdf"]
