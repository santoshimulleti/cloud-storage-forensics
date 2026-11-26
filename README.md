# Cloud Storage Forensic Evidence Acquisition and Artifact Classification

A Streamlit-based digital forensics prototype for acquiring evidence, verifying file integrity, recovering file fragments, classifying artifacts using machine learning, and generating forensic reports.

## Key Features
- Evidence upload and SHA-256 hash verification
- File carving for PNG, JPEG, PDF, and ZIP formats
- File feature extraction, including entropy and printable-character ratio
- Random Forest artifact classification
- Investigation analysis to flag suspicious file characteristics for review
- Chain of custody and local evidence audit logging
- PDF forensic report generation
- Simulated cloud evidence acquisition from a local storage folder
- Dark purple Streamlit interface

## Technology Stack
- Python
- Streamlit
- Pandas
- Scikit-learn
- Joblib
- ReportLab

## Run Locally
1. Clone this repository.
2. Create and activate a Python virtual environment.
3. Install dependencies:
   `pip install -r requirements.txt`
4. Start the application:
   `python -m streamlit run app.py`

## Machine Learning
The prototype uses a trained Random Forest model. Its training dataset consists of a small set of synthetic samples. Reported test results should not be interpreted as real-world forensic accuracy or performance.

## Important Limitations
- Cloud acquisition is demonstrated using a simulated local folder; live AWS, Google Drive, or other cloud-provider API integration is not implemented.
- The audit log is a local CSV file and is not a tamper-proof or legally validated chain-of-custody system.
- File carving and classification support a limited set of formats and require further testing on real-world evidence.
- Investigation flags indicate items for human review; they do not prove malware or malicious activity.
- The application is an academic prototype and is not a substitute for validated forensic tools or procedures.

## Academic Project
Developed as a final-year B.Tech Cyber Security project.
