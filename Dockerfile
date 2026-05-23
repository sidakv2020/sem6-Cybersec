# Dockerfile for Enterprise Container Image Vulnerability Scanner

# Use official lightweight Python image
FROM python:3.11-slim

# Install system dependencies required by Syft and Grype
RUN apt-get update && \
    apt-get install -y curl gnupg && \
    rm -rf /var/lib/apt/lists/*

# Install Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
# Install Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Set working directory
WORKDIR /app

# Copy project files
COPY requirements.txt .
COPY scanner.py .
COPY Makefile .
COPY architecture_diagram.md .
COPY deployment_brief.md .
COPY threat_model.md .
COPY README.md .
COPY logs/ logs/ || true

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Expose no ports (CLI tool only)
# Entrypoint defaults to running the scanner via arguments
ENTRYPOINT ["python", "scanner.py"]
