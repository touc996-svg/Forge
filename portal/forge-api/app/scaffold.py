"""Generate a fixed, approved golden path without executing submitted code."""

import io
import zipfile

from .governance import identifier


def python_api(name):
    identifier(name)
    source = """from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health():
    return {"status": "healthy"}
"""
    files = {
        "app.py": source,
        "test_app.py": """from fastapi.testclient import TestClient
from app import app

def test_health():
    assert TestClient(app).get("/health").json() == {"status": "healthy"}
""",
        "requirements.txt": "fastapi==0.141.1\nuvicorn[standard]==0.52.1\n",
        "requirements-dev.txt": "pytest>=9.0.3,<10\nhttpx>=0.27,<1\npip-audit>=2.7,<3\n",
        "Dockerfile": """FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8000"]
""",
        ".dockerignore": ".git\n.venv\n.env\n.env.*\n__pycache__\n",
        ".gitignore": ".venv/\n.env\n.env.*\n__pycache__/\n",
        ".github/workflows/ci.yml": """name: Validate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.14"
      - run: python -m pip install -r requirements.txt -r requirements-dev.txt
      - run: python -m pytest -q
      - run: pip-audit -r requirements.txt -r requirements-dev.txt
      - run: docker build -t local-candidate .
      - uses: aquasecurity/trivy-action@v0.36.0
        with:
          scan-type: image
          image-ref: local-candidate
          severity: HIGH,CRITICAL
          ignore-unfixed: false
          exit-code: "1"
""",
        "README.md": f"# {name}\n\nFORGE Python API golden path. Local build only; no automatic publish or deployment. Run tests and strict image scan before requesting promotion.\n",
    }
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, data in sorted(files.items()):
            info = zipfile.ZipInfo(name + "/" + path)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return stream.getvalue()
