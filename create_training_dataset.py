
from pathlib import Path
from PIL import Image
from reportlab.pdfgen import canvas
from io import BytesIO
import random
import zipfile

random.seed(42)

BASE = Path("data/training_samples")

CATEGORIES = ["Image", "Document", "Archive", "Text"]

for category in CATEGORIES:
    (BASE / category).mkdir(parents=True, exist_ok=True)

# 1. Generate valid PNG and JPEG images
for i in range(12):
    pixels = [
        (
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255)
        )
        for _ in range(64 * 64)
    ]

    img = Image.new("RGB", (64, 64))
    img.putdata(pixels)

    extension = ".png" if i % 2 == 0 else ".jpg"
    output = BASE / "Image" / f"image_{i}{extension}"

    img.save(output, quality=85)

# 2. Generate valid PDF documents
for i in range(12):
    buffer = BytesIO()
    pdf = canvas.Canvas(buffer)

    pdf.drawString(70, 750, f"Forensic Sample Document {i}")
    pdf.drawString(70, 720, "Cloud Storage Evidence Analysis")
    pdf.drawString(70, 690, f"Sample ID: DOC-{i:03d}")

    pdf.save()

    output = BASE / "Document" / f"document_{i}.pdf"
    output.write_bytes(buffer.getvalue())

# 3. Generate valid ZIP archives
for i in range(12):
    output = BASE / "Archive" / f"archive_{i}.zip"

    with zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED
    ) as archive:
        archive.writestr(
            f"sample_{i}.txt",
            f"Cloud forensic archive sample number {i}"
        )

        archive.writestr(
            "evidence_info.txt",
            "Training sample for artifact classification"
        )

# 4. Generate text files
for i in range(12):
    output = BASE / "Text" / f"text_{i}.txt"

    content = (
        f"Cloud Forensic Training Sample {i}\n"
        f"Evidence ID: TXT-{i:03d}\n"
        "This is a labelled text artifact.\n"
        "Used for prototype ML classification.\n"
    )

    output.write_text(content, encoding="utf-8")

print("\nTraining dataset created successfully!")

for category in CATEGORIES:
    files = list((BASE / category).glob("*"))
    print(f"{category}: {len(files)} samples")

print(f"\nTotal samples: {sum(len(list((BASE / c).glob('*'))) for c in CATEGORIES)}")