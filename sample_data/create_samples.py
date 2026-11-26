"""
Run this script to generate sample.docx and sample.xlsx for demo.
Requires: pip install python-docx openpyxl
"""
import os
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Create sample.docx
try:
    from docx import Document
    doc = Document()
    doc.add_paragraph("Customer: Rahul Sharma")
    doc.add_paragraph("Phone: 9876543210 | Email: rahul@example.com")
    doc.add_paragraph("Aadhaar: 9999 4105 7058 | PAN: ABCDE1234F")
    docx_path = os.path.join(SCRIPT_DIR, "sample.docx")
    doc.save(docx_path)
    print(f"Created {docx_path}")
except ImportError:
    print("Install python-docx to create sample.docx: pip install python-docx")

# Create sample.xlsx
try:
    import pandas as pd
    df = pd.DataFrame({
        "name": ["Rahul Sharma", "Priya Patel"],
        "phone": ["9876543210", "8765432109"],
        "email": ["rahul@example.com", "priya@example.com"],
    })
    xlsx_path = os.path.join(SCRIPT_DIR, "sample.xlsx")
    df.to_excel(xlsx_path, index=False)
    print(f"Created {xlsx_path}")
except ImportError:
    print("Install openpyxl/pandas to create sample.xlsx: pip install pandas openpyxl")
