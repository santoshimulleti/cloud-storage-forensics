
import hashlib
import math
from collections import Counter
from pathlib import Path
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

import streamlit as st

from models.artifact_classifier import classify_file
from audit_logger import log_audit_event, AUDIT_FILE
from cloud_acquisition import list_cloud_files, acquire_cloud_evidence
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Cloud Storage Forensics",
    page_icon="🔍",
    layout="wide"
)


# ============================================================
# PROJECT DIRECTORIES
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

EVIDENCE_DIR = BASE_DIR / "evidence"
RECOVERED_DIR = BASE_DIR / "recovered_files"
REPORTS_DIR = BASE_DIR / "reports"
DATABASE_DIR = BASE_DIR / "database"
MODELS_DIR = BASE_DIR / "models"

for directory in [
    EVIDENCE_DIR,
    RECOVERED_DIR,
    REPORTS_DIR,
    DATABASE_DIR,
    MODELS_DIR
]:
    directory.mkdir(exist_ok=True)


# ============================================================
# SHA-256 HASH
# ============================================================

def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        while True:
            data = file.read(4096)

            if not data:
                break

            sha256.update(data)

    return sha256.hexdigest()


# ============================================================
# FILE TYPE IDENTIFICATION
# ============================================================

def identify_file_type(file_path):

    extension = Path(file_path).suffix.lower()

    file_types = {
        ".txt": "Text File",
        ".pdf": "PDF Document",
        ".jpg": "JPEG Image",
        ".jpeg": "JPEG Image",
        ".png": "PNG Image",
        ".gif": "GIF Image",
        ".doc": "Word Document",
        ".docx": "Word Document",
        ".xls": "Excel Spreadsheet",
        ".xlsx": "Excel Spreadsheet",
        ".csv": "CSV Dataset",
        ".zip": "ZIP Archive",
        ".rar": "RAR Archive",
        ".7z": "7-Zip Archive",
        ".html": "HTML Document",
        ".json": "JSON File",
        ".xml": "XML File",
        ".py": "Python Source File",
        ".js": "JavaScript File",
        ".mp3": "Audio File",
        ".mp4": "Video File"
    }

    return file_types.get(
        extension,
        "Unknown File Type"
    )


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def extract_file_features(file_path):

    file_path = Path(file_path)

    with open(file_path, "rb") as file:
        data = file.read()

    file_size = len(data)

    sha256_hash = hashlib.sha256(data).hexdigest()

    # Calculate Shannon entropy
    entropy = 0.0

    if file_size > 0:

        byte_counts = Counter(data)

        for count in byte_counts.values():

            probability = count / file_size

            entropy -= probability * math.log2(probability)

    # Calculate printable character percentage
    printable_count = sum(
        1 for byte_value in data
        if 32 <= byte_value <= 126
    )

    printable_percentage = (
        (printable_count / file_size) * 100
        if file_size > 0 else 0
    )

    # Detect file signature
    signatures = {
        b"\x89PNG\r\n\x1a\n": "PNG",
        b"\xff\xd8\xff": "JPEG",
        b"%PDF": "PDF",
        b"PK\x03\x04": "ZIP"
    }

    detected_signature = "Unknown"

    for signature, file_type in signatures.items():

        if data.startswith(signature):
            detected_signature = file_type
            break

    return {
        "File Name": file_path.name,
        "File Size (bytes)": file_size,
        "Extension": file_path.suffix.lower() or "No extension",
        "SHA-256": sha256_hash,
        "Entropy": round(entropy, 4),
        "Printable Characters (%)": round(
            printable_percentage, 2
        ),
        "Detected Signature": detected_signature
    }


# ============================================================
# FILE CARVING
# ============================================================

def carve_files(evidence_path):

    recovered_files = []

    with open(evidence_path, "rb") as file:
        data = file.read()

    signatures = {
        "JPEG": b"\xff\xd8\xff",
        "PNG": b"\x89PNG\r\n\x1a\n",
        "PDF": b"%PDF",
        "ZIP": b"PK\x03\x04"
    }

    extensions = {
        "JPEG": ".jpg",
        "PNG": ".png",
        "PDF": ".pdf",
        "ZIP": ".zip"
    }

    for file_type, signature in signatures.items():

        start_position = 0

        while True:

            position = data.find(
                signature,
                start_position
            )

            if position == -1:
                break

            extension = extensions[file_type]

            recovered_name = (
                f"recovered_{file_type.lower()}_"
                f"{position}{extension}"
            )

            recovered_path = RECOVERED_DIR / recovered_name

            if file_type == "JPEG":

                end_marker = b"\xff\xd9"

                end_position = data.find(
                    end_marker,
                    position + len(signature)
                )

                if end_position != -1:
                    end_position += len(end_marker)
                    carved_data = data[position:end_position]
                else:
                    carved_data = data[position:]

            elif file_type == "PNG":

                end_marker = b"\x00\x00\x00\x00IEND\xaeB`\x82"

                end_position = data.find(
                    end_marker,
                    position + len(signature)
                )

                if end_position != -1:
                    end_position += len(end_marker)
                    carved_data = data[position:end_position]
                else:
                    carved_data = data[position:]

            elif file_type == "PDF":

                end_marker = b"%%EOF"

                end_position = data.find(
                    end_marker,
                    position + len(signature)
                )

                if end_position != -1:
                    end_position += len(end_marker)
                    if data[end_position:end_position + 2] == bytes([13, 10]):
                        end_position += 2
                    elif data[end_position:end_position + 1] == bytes([10]):
                        end_position += 1
                    carved_data = data[position:end_position]
                else:
                    carved_data = data[position:]

            elif file_type == "ZIP":

                end_marker = b"PK\x05\x06"
                end_position = data.rfind(end_marker)

                if end_position == -1 or end_position < position:
                    continue

                if end_position + 22 > len(data):
                    continue

                comment_length = int.from_bytes(
                    data[end_position + 20:end_position + 22],
                    byteorder="little"
                )

                archive_end = end_position + 22 + comment_length

                if archive_end > len(data):
                    continue

                carved_data = data[position:archive_end]

            else:
                carved_data = data[position:]

            with open(recovered_path, "wb") as recovered_file:
                recovered_file.write(carved_data)

            recovered_files.append({
                "name": recovered_name,
                "type": file_type,
                "position": position,
                "path": recovered_path
            })

            if file_type == "ZIP":
                start_position = archive_end
            else:
                start_position = position + len(signature)

    return recovered_files


# ============================================================
# INVESTIGATION ANALYSIS
# ============================================================

def analyze_investigation(evidence_path, recovered_files):

    """Generate rule-based forensic review indicators."""

    evidence_path = Path(evidence_path)

    features = extract_file_features(evidence_path)

    findings = []

    extension = evidence_path.suffix.lower()
    signature = features["Detected Signature"]

    signature_extensions = {
        "PNG": {".png"},
        "JPEG": {".jpg", ".jpeg"},
        "PDF": {".pdf"},
        "ZIP": {".zip"}
    }

    # Check extension and file signature
    if (
        signature in signature_extensions
        and extension not in signature_extensions[signature]
    ):

        findings.append({
            "Finding": "File extension and detected signature do not match",
            "Severity": "Review",
            "Details": (
                f"Extension is '{extension or 'none'}' but the file "
                f"begins with a {signature} signature. "
                "Verify the file's origin and naming."
            )
        })

    # Check byte entropy
    if features["Entropy"] >= 7.5:

        findings.append({
            "Finding": "High byte entropy",
            "Severity": "Review",
            "Details": (
                f"Measured entropy is {features['Entropy']} bits per byte. "
                "This can occur in compressed, encrypted, or random data; "
                "it is not by itself evidence of malicious activity."
            )
        })

    else:

        findings.append({
            "Finding": "Byte entropy recorded",
            "Severity": "Information",
            "Details": (
                f"Measured entropy is {features['Entropy']} bits per byte."
            )
        })

    # Recovered artifact count
    findings.append({
        "Finding": "Recovered artifact count",
        "Severity": "Information",
        "Details": (
            f"The current carving run recorded "
            f"{len(recovered_files)} recovered artifact(s)."
        )
    })

    # Recovered artifact types
    if recovered_files:

        recovered_types = sorted({
            str(item.get("type", "Unknown"))
            for item in recovered_files
        })

        findings.append({
            "Finding": "Recovered artifact types",
            "Severity": "Information",
            "Details": (
                "Detected carved types: "
                + ", ".join(recovered_types)
            )
        })

    return findings


# ============================================================
# PDF FORENSIC REPORT GENERATION
# ============================================================

def generate_forensic_report(
    evidence_path,
    recovered_files,
    classification_result=None,
    original_hash=None,
    investigation_findings=None
):

    evidence_path = Path(evidence_path)

    current_hash = calculate_sha256(evidence_path)

    if original_hash is None:
        original_hash = current_hash

    integrity_status = (
        "VERIFIED"
        if original_hash == current_hash
        else "COMPROMISED"
    )

    file_size = evidence_path.stat().st_size
    file_type = identify_file_type(evidence_path)

    features = extract_file_features(evidence_path)

    if investigation_findings is None:
        investigation_findings = []

    report_buffer = BytesIO()

    document = SimpleDocTemplate(
        report_buffer,
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    small_style = ParagraphStyle(
        "SmallReportText",
        parent=styles["Normal"],
        fontSize=8,
        leading=11
    )

    story = []

    story.append(Paragraph(
        "CLOUD STORAGE FORENSIC INVESTIGATION REPORT",
        styles["Title"]
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "Evidence Acquisition and Artifact Classification",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 15))

    report_date = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    story.append(Paragraph(
        f"<b>Report Generated:</b> {escape(report_date)}",
        styles["Normal"]
    ))

    story.append(Spacer(1, 15))

    # --------------------------------------------------------
    # 1. EVIDENCE INFORMATION
    # --------------------------------------------------------

    story.append(Paragraph(
        "1. Evidence Information",
        styles["Heading2"]
    ))

    evidence_table_data = [
        ["Field", "Value"],
        ["Evidence File", escape(evidence_path.name)],
        ["File Type", escape(file_type)],
        ["File Size", f"{file_size} bytes"],
        ["SHA-256", escape(original_hash)],
        ["Integrity Status", integrity_status]
    ]

    evidence_table = Table(
        evidence_table_data,
        colWidths=[1.5 * inch, 4.8 * inch]
    )

    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B55")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(evidence_table)
    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 2. HASH VERIFICATION
    # --------------------------------------------------------

    story.append(Paragraph(
        "2. Hash Verification",
        styles["Heading2"]
    ))

    story.append(Paragraph(
        f"Original SHA-256: {escape(original_hash)}",
        small_style
    ))

    story.append(Paragraph(
        f"Current SHA-256: {escape(current_hash)}",
        small_style
    ))

    story.append(Paragraph(
        f"Integrity Result: <b>{integrity_status}</b>",
        styles["Normal"]
    ))

    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 3. FEATURE EXTRACTION
    # --------------------------------------------------------

    story.append(Paragraph(
        "3. Feature Extraction Results",
        styles["Heading2"]
    ))

    feature_table_data = [
        ["Feature", "Extracted Value"]
    ]

    for feature_name, feature_value in features.items():

        feature_table_data.append([
            escape(str(feature_name)),
            Paragraph(
                escape(str(feature_value)),
                small_style
            )
        ])

    feature_table = Table(
        feature_table_data,
        colWidths=[2.5 * inch, 3.8 * inch]
    )

    feature_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B55")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(feature_table)
    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 4. ARTIFACT CLASSIFICATION
    # --------------------------------------------------------

    story.append(Paragraph(
        "4. Artifact Classification",
        styles["Heading2"]
    ))

    if classification_result:

        confidence = classification_result.get("confidence")

        confidence_text = (
            f"{confidence:.2%}"
            if isinstance(confidence, (int, float))
            else "Not available"
        )

        classification_table = Table([
            ["Field", "Value"],
            [
                "Predicted Category",
                escape(str(
                    classification_result.get(
                        "category", "Not available"
                    )
                ))
            ],
            [
                "Classification Method",
                escape(str(
                    classification_result.get(
                        "method", "Not available"
                    )
                ))
            ],
            ["Confidence", confidence_text]
        ], colWidths=[2.5 * inch, 3.8 * inch])

        classification_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B55")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8)
        ]))

        story.append(classification_table)

    else:

        story.append(Paragraph(
            "Artifact classification was not run for this evidence file.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 5. FILE CARVING RESULTS
    # --------------------------------------------------------

    story.append(Paragraph(
        "5. File Carving Results",
        styles["Heading2"]
    ))

    if recovered_files:

        recovered_table_data = [
            ["File Name", "Type", "Position"]
        ]

        for recovered in recovered_files:

            recovered_table_data.append([
                Paragraph(
                    escape(str(recovered["name"])),
                    small_style
                ),
                escape(str(recovered["type"])),
                f'{recovered["position"]} bytes'
            ])

        recovered_table = Table(
            recovered_table_data,
            colWidths=[3.2 * inch, 1.5 * inch, 1.6 * inch]
        )

        recovered_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B55")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8)
        ]))

        story.append(recovered_table)

    else:

        story.append(Paragraph(
            "No recovered files were recorded.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 6. INVESTIGATION FINDINGS
    # --------------------------------------------------------

    story.append(Paragraph(
        "6. Investigation Analysis Findings",
        styles["Heading2"]
    ))

    if investigation_findings:

        findings_table_data = [
            ["Finding", "Severity", "Details"]
        ]

        for finding in investigation_findings:

            findings_table_data.append([
                Paragraph(
                    escape(str(finding.get("Finding", ""))),
                    small_style
                ),
                escape(str(finding.get("Severity", ""))),
                Paragraph(
                    escape(str(finding.get("Details", ""))),
                    small_style
                )
            ])

        findings_table = Table(
            findings_table_data,
            colWidths=[
                1.8 * inch,
                1.0 * inch,
                3.5 * inch
            ],
            repeatRows=1
        )

        findings_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B55")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8)
        ]))

        story.append(findings_table)

    else:

        story.append(Paragraph(
            "Investigation analysis was not performed for this evidence.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "Investigation findings are rule-based indicators for review. "
        "They do not independently establish malicious activity.",
        small_style
    ))

    story.append(Spacer(1, 20))

    # --------------------------------------------------------
    # 7. INVESTIGATION SUMMARY
    # --------------------------------------------------------

    story.append(Paragraph(
        "7. Investigation Summary",
        styles["Heading2"]
    ))

    story.append(Paragraph(
        f"Evidence file analyzed: {escape(evidence_path.name)}",
        styles["Normal"]
    ))

    story.append(Paragraph(
        f"Recovered file count: {len(recovered_files)}",
        styles["Normal"]
    ))

    story.append(Paragraph(
        f"Investigation findings: {len(investigation_findings)}",
        styles["Normal"]
    ))

    story.append(Spacer(1, 25))

    story.append(Paragraph(
        "End of Forensic Report",
        styles["Heading2"]
    ))

    story.append(Paragraph(
        "This report was generated by the Cloud Storage "
        "Forensic Evidence Acquisition application.",
        styles["Normal"]
    ))

    document.build(story)

    return report_buffer.getvalue()


# ============================================================
# SIDEBAR
# ============================================================

st.sidebar.title("🔍 Forensic Workflow")

st.sidebar.markdown("""
### Investigation Pipeline

**1. 📁 Evidence Acquisition**

Upload forensic evidence.

**2. 🔐 Hash Verification**

Verify evidence integrity.

**3. 🔎 File Carving**

Recover embedded files.

**4. 🧬 Feature Extraction**

Extract file characteristics.

**5. 🤖 ML Classification**

Classify recovered artifacts.

**6. 📊 Investigation**

Analyze forensic results.

**7. 📄 Forensic Report**

Generate investigation report.
""")

st.sidebar.divider()

st.sidebar.info(
    "Cloud Storage Forensic Evidence Acquisition "
    "and Artifact Classification"
)


# ============================================================
# MAIN HEADER
# ============================================================

st.title("🔍 Cloud Storage Forensic Evidence Acquisition")

st.subheader(
    "Cloud Forensic Evidence Analysis and Artifact Classification"
)

st.write(
    "This system assists investigators in acquiring, "
    "verifying, recovering, and analyzing digital evidence "
    "from cloud storage environments."
)

st.divider()


# ============================================================
# DASHBOARD
# ============================================================

st.header("📊 Forensic Dashboard")

col1, col2, col3 = st.columns(3)

with col1:

    evidence_count = sum(
        1 for file in EVIDENCE_DIR.iterdir()
        if file.is_file()
    )

    st.metric("Evidence Files", evidence_count)

with col2:

    recovered_count = sum(
        1 for file in RECOVERED_DIR.iterdir()
        if file.is_file()
    )

    st.metric("Recovered Files", recovered_count)

with col3:

    report_count = sum(
        1 for file in REPORTS_DIR.iterdir()
        if file.is_file()
    )

    st.metric("Reports", report_count)

st.divider()


# ============================================================
# EVIDENCE ACQUISITION
# ============================================================

st.header("📁 Evidence Acquisition")

uploaded_file = st.file_uploader(
    "Select Evidence File",
    type=None,
    help="Upload a forensic evidence file."
)

if uploaded_file is not None:

    evidence_path = (
        EVIDENCE_DIR / Path(uploaded_file.name).name
    )

    with open(evidence_path, "wb") as file:
        file.write(uploaded_file.getbuffer())

    st.success(
        f"Evidence acquired successfully: {uploaded_file.name}"
    )

    original_hash = calculate_sha256(evidence_path)

    st.session_state["original_hash"] = original_hash
    st.session_state["evidence_path"] = str(evidence_path)
    # Record evidence acquisition in the audit trail
    audit_upload_key = f"{evidence_path}|{original_hash}"

    if st.session_state.get("last_audited_evidence") != audit_upload_key:

        log_audit_event(
            action="Evidence Acquired",
            evidence_path=evidence_path,
            sha256=original_hash,
            details=f"Evidence uploaded successfully. Size: {uploaded_file.size} bytes"
        )

        st.session_state["last_audited_evidence"] = audit_upload_key

    identified_type = identify_file_type(evidence_path)

    col1, col2 = st.columns(2)

    with col1:

        st.write("**File Name**")
        st.code(uploaded_file.name)

        st.write("**Identified File Type**")
        st.code(identified_type)

    with col2:

        st.write("**File Size**")
        st.code(f"{uploaded_file.size / 1024:.2f} KB")

        st.write("**SHA-256**")
        st.code(original_hash)

# ============================================================
# CLOUD STORAGE EVIDENCE ACQUISITION
# ============================================================

st.divider()

st.header("☁️ Cloud Storage Evidence Acquisition")

st.write(
    "Select a file from the simulated cloud storage folder "
    "and acquire it into the forensic evidence repository."
)

cloud_files = list_cloud_files()

if cloud_files:

    selected_cloud_file = st.selectbox(
        "Select Cloud Storage File",
        options=cloud_files,
        format_func=lambda file_path: file_path.name,
        key="cloud_evidence_selector"
    )

    if st.button("☁️ Acquire Cloud Evidence"):

        try:

            acquisition_result = acquire_cloud_evidence(
                selected_cloud_file
            )

            acquired_path = Path(
                acquisition_result["destination"]
            )

            cloud_hash = calculate_sha256(acquired_path)

            st.session_state["evidence_path"] = str(acquired_path)
            st.session_state["original_hash"] = cloud_hash

            log_audit_event(
                action="Cloud Evidence Acquired",
                evidence_path=acquired_path,
                sha256=cloud_hash,
                details=(
                    f"Source: {acquisition_result['source']}; "
                    f"Size: {acquisition_result['size']} bytes"
                )
            )

            st.success("Cloud evidence acquired successfully!")

            st.write("**Acquired File:**", acquisition_result["filename"])
            st.write("**File Size:**", f"{acquisition_result['size']} bytes")
            st.write("**Acquisition Time:**", acquisition_result["acquired_at"])

            st.write("**SHA-256 Hash:**")
            st.code(cloud_hash)

            st.info(
                "The acquired file is now selected for the existing "
                "forensic analysis workflow."
            )

        except Exception as error:

            st.error(f"Cloud acquisition failed: {error}")

else:

    st.info(
        "No files found. Add files to the simulated_cloud_storage folder."
    )


# ============================================================
# HASH VERIFICATION
# ============================================================

st.divider()

st.header("🔐 Hash Verification")

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])
    original_hash = st.session_state["original_hash"]

    if evidence_path.exists():

        current_hash = calculate_sha256(evidence_path)

        col1, col2 = st.columns(2)

        with col1:
            st.write("**Original SHA-256**")
            st.code(original_hash)

        with col2:
            st.write("**Current SHA-256**")
            st.code(current_hash)

        if original_hash == current_hash:

            st.success(
                "INTEGRITY VERIFIED — "
                "The evidence file has not been modified."
            )

        else:

            st.error(
                "INTEGRITY COMPROMISED — "
                "The evidence file has been modified."
            )
        # Record hash verification in the audit trail
        verification_status = (
            "INTEGRITY VERIFIED"
            if original_hash == current_hash
            else "INTEGRITY COMPROMISED"
        )

        verification_key = (
            f"{evidence_path}|{current_hash}|{verification_status}"
        )

        if st.session_state.get("last_audited_verification") != verification_key:
            log_audit_event(
                action="Hash Verification",
                evidence_path=evidence_path,
                sha256=current_hash,
                details=verification_status
            )

            st.session_state["last_audited_verification"] = verification_key

else:

    st.info("Upload evidence to perform hash verification.")


# ============================================================
# FILE CARVING
# ============================================================

st.divider()

st.header("🔎 File Carving")

st.write(
    "File carving searches evidence for known file signatures "
    "and attempts to recover embedded files."
)

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])

    if st.button("🔎 Start File Carving"):

        for file in RECOVERED_DIR.iterdir():

            if file.is_file():
                file.unlink()
        recovered_files = carve_files(evidence_path)

        st.session_state["recovered_files"] = recovered_files

        log_audit_event(
            action="File Carving",
            evidence_path=evidence_path,
            sha256=calculate_sha256(evidence_path),
            details=f"Recovered {len(recovered_files)} file(s)"
        )

        # Previous investigation results are no longer current.
        st.session_state.pop("investigation_findings", None)
        if recovered_files:

            st.success(
                f"File carving completed. "
                f"{len(recovered_files)} file(s) recovered."
            )

            st.subheader("📦 Recovered Files")

            for recovered in recovered_files:

                st.write(f"File: {recovered['name']}")
                st.write(f"Type: {recovered['type']}")

                st.write(
                    f"Signature position: "
                    f"{recovered['position']} bytes"
                )

                with open(recovered["path"], "rb") as file:
                    recovered_data = file.read()

                st.download_button(
                    label=f"Download {recovered['name']}",
                    data=recovered_data,
                    file_name=recovered["name"],
                    key=recovered["name"]
                )

                st.divider()

        else:

            st.warning(
                "No supported embedded file signatures "
                "were found in this evidence."
            )

else:

    st.info("Upload evidence before starting file carving.")


# ============================================================
# FEATURE EXTRACTION DASHBOARD
# ============================================================

st.divider()

st.header("🧬 Feature Extraction")

st.write(
    "Extract forensic characteristics such as file size, "
    "SHA-256, entropy, printable character percentage, "
    "extension, and detected file signature."
)

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])

    if evidence_path.exists():

        if st.button("🧬 Extract File Features"):

            try:

                extracted_features = extract_file_features(
                    evidence_path
                )

                st.session_state["extracted_features"] = (
                    extracted_features
                )

                log_audit_event(
                    action="Feature Extraction",
                    evidence_path=evidence_path,
                    sha256=calculate_sha256(evidence_path),
                    details="Forensic features extracted successfully"
                )

                st.success(
                    "Feature extraction completed successfully!"
                )

            except Exception as e:

                st.error(f"Feature extraction failed: {e}")

        if "extracted_features" in st.session_state:

            features = st.session_state["extracted_features"]

            st.subheader("Extracted Feature Results")

            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric(
                    "File Size",
                    f'{features["File Size (bytes)"]} bytes'
                )

            with col2:
                st.metric(
                    "Entropy",
                    features["Entropy"]
                )

            with col3:
                st.metric(
                    "Printable Characters",
                    f'{features["Printable Characters (%)"]}%'
                )

            st.write("**Complete Feature Details**")

            st.dataframe(
                [
                    {
                        "Feature": str(key),
                        "Value": str(value)
                    }
                    for key, value in features.items()
                ],
                width="stretch",
                hide_index=True
            )

else:

    st.info(
        "Upload an evidence file before extracting features."
    )


# ============================================================
# MACHINE LEARNING / ARTIFACT CLASSIFICATION
# ============================================================

st.divider()

st.header("🤖 Artifact Classification")

st.write(
    "Classify the uploaded evidence using the trained "
    "Random Forest artifact classification model."
)

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])

    if evidence_path.exists():

        if st.button("🤖 Classify Evidence Artifact"):

            try:

                result = classify_file(evidence_path)

                st.session_state["classification_result"] = result
                log_audit_event(
                    action="ML Classification",
                    evidence_path=evidence_path,
                    sha256=calculate_sha256(evidence_path),
                    details=(
                        f"Category: {result.get('category', 'Unknown')}; "
                        f"Confidence: {result.get('confidence', 'Not available')}"
                    )
                )

                st.success(
                    "Random Forest classification completed."
                )

            except Exception as e:

                st.error(
                    f"Artifact classification failed: {e}"
                )

        if "classification_result" in st.session_state:

            result = st.session_state["classification_result"]

            confidence = result.get("confidence")

            confidence_text = (
                f"{confidence:.2%}"
                if isinstance(confidence, (int, float))
                else "Not available"
            )

            col1, col2 = st.columns(2)

            with col1:

                st.metric(
                    "Predicted Category",
                    result.get("category", "Unknown")
                )

            with col2:

                st.metric(
                    "Model Confidence",
                    confidence_text
                )

            st.write(
                "**Classification Method:**",
                result.get("method", "Not available")
            )

            st.write("**Extracted Classification Features**")

            st.json(result.get("features", {}))

            st.caption(
                "Research prototype: the Random Forest model was trained "
                "on a synthetic labelled dataset. Its confidence score "
                "is a model estimate, not a validated measure of "
                "real-world forensic accuracy."
            )

else:

    st.info(
        "Upload an evidence file before running artifact classification."
    )


# ============================================================
# INVESTIGATION ANALYSIS DASHBOARD
# ============================================================

st.divider()

st.header("📊 Investigation Analysis")

st.write(
    "Review evidence characteristics, extension/signature consistency, "
    "entropy, and recovered artifacts. Findings are rule-based indicators "
    "for review, not proof of malicious activity."
)

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])

    if evidence_path.exists():

        if st.button("📊 Run Investigation Analysis"):

            try:

                recovered_for_analysis = st.session_state.get(
                    "recovered_files", []
                )

                findings = analyze_investigation(
                    evidence_path,
                    recovered_for_analysis
                )

                st.session_state["investigation_findings"] = findings

                log_audit_event(
                    action="Investigation Analysis",
                    evidence_path=evidence_path,
                    sha256=calculate_sha256(evidence_path),
                    details="Investigation analysis completed successfully"
                )

                st.success(
                    "Investigation analysis completed successfully!"
                )

            except Exception as e:

                st.error(
                    f"Investigation analysis failed: {e}"
                )

        if "investigation_findings" in st.session_state:

            findings = st.session_state["investigation_findings"]

            review_count = sum(
                1
                for item in findings
                if item["Severity"] == "Review"
            )

            info_count = sum(
                1
                for item in findings
                if item["Severity"] == "Information"
            )

            col1, col2, col3 = st.columns(3)

            with col1:

                st.metric(
                    "Total Findings",
                    len(findings)
                )

            with col2:

                st.metric(
                    "Items for Review",
                    review_count
                )

            with col3:

                st.metric(
                    "Informational Findings",
                    info_count
                )

            st.subheader("Investigation Findings")

            st.dataframe(
                findings,
                width="stretch",
                hide_index=True
            )

            st.caption(
                "Interpret findings in context. Entropy, extension "
                "mismatch, and recovered signatures alone cannot "
                "establish an attack."
            )

else:

    st.info(
        "Upload an evidence file before running investigation analysis."
    )


# ============================================================
# STORED EVIDENCE
# ============================================================

st.divider()

st.header("📂 Stored Evidence")

evidence_files = [
    file for file in EVIDENCE_DIR.iterdir()
    if file.is_file()
]

if evidence_files:

    for file in evidence_files:

        st.write(f"📄 {file.name}")

else:

    st.write("No evidence files stored yet.")


# ============================================================
# RECOVERED FILES
# ============================================================

st.divider()

st.header("📦 Recovered Files")

recovered_files_on_disk = [
    file for file in RECOVERED_DIR.iterdir()
    if file.is_file()
]

if recovered_files_on_disk:

    for file in recovered_files_on_disk:

        st.write(f"📄 {file.name}")

else:

    st.write("No recovered files yet.")


# ============================================================
# PDF FORENSIC REPORT
# ============================================================

st.divider()

st.header("📄 Forensic Report Generation")

st.write(
    "Generate a downloadable PDF report containing evidence "
    "information, SHA-256 verification, feature extraction, "
    "file carving results, and investigation findings."
)

if "evidence_path" in st.session_state:

    evidence_path = Path(st.session_state["evidence_path"])

    if evidence_path.exists():

        recovered_for_report = st.session_state.get(
            "recovered_files", []
        )

        investigation_for_report = st.session_state.get(
            "investigation_findings", []
        )

        if st.button("📄 Generate PDF Forensic Report"):

            try:

                report_data = generate_forensic_report(
                    evidence_path,
                    recovered_for_report,
                    st.session_state.get("classification_result"),
                    st.session_state.get("original_hash"),
                    investigation_for_report
                )

                report_filename = (
                    "forensic_report_"
                    + datetime.now().strftime("%Y%m%d_%H%M%S")
                    + ".pdf"
                )

                report_path = REPORTS_DIR / report_filename

                with open(report_path, "wb") as report_file:

                    report_file.write(report_data)

                st.session_state["latest_report_data"] = report_data

                st.session_state["latest_report_name"] = (
                    report_filename
                )

                log_audit_event(
                    action="Forensic Report Generation",
                    evidence_path=evidence_path,
                    sha256=calculate_sha256(evidence_path),
                    details=f"PDF report generated: {report_filename}"
                )

                st.success(
                    "PDF forensic report generated successfully!"
                )

            except Exception as e:

                st.error(
                    f"PDF report generation failed: {e}"
                )

        if "latest_report_data" in st.session_state:

            st.download_button(
                label="⬇️ Download PDF Forensic Report",
                data=st.session_state["latest_report_data"],
                file_name=st.session_state["latest_report_name"],
                mime="application/pdf"
            )

else:

    st.info(
        "Upload an evidence file before generating a forensic report."
    )


# ============================================================
# PROJECT INFORMATION
# ============================================================

st.divider()

st.caption(
    "Cloud Storage Forensic Evidence Acquisition via "
    "Machine Learning-based File Carving and Artifact Classification"
)
# ============================================================
# CHAIN OF CUSTODY & EVIDENCE AUDIT TRAIL
# ============================================================

st.divider()

st.header("🔗 Chain of Custody & Evidence Audit Trail")

st.write(
    "This section maintains an application-level record of "
    "evidence acquisition and forensic analysis activities."
)

if AUDIT_FILE.exists() and AUDIT_FILE.stat().st_size > 0:

    import csv

    with open(
        AUDIT_FILE,
        "r",
        newline="",
        encoding="utf-8"
    ) as audit_file:

        audit_rows = list(csv.DictReader(audit_file))

    if audit_rows:

        st.metric("Total Audit Events", len(audit_rows))

        st.dataframe(
            audit_rows,
            use_container_width=True,
            hide_index=True
        )

        with open(AUDIT_FILE, "rb") as audit_file:

            st.download_button(
                label="⬇️ Download Evidence Audit Trail (CSV)",
                data=audit_file.read(),
                file_name="evidence_audit_log.csv",
                mime="text/csv",
                key="download_evidence_audit_trail"
            )

    else:

        st.info("No audit events recorded yet.")

else:

    st.info("No audit events recorded yet.")