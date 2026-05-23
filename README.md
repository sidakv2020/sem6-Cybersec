# Container Image Vulnerability Scanner

## What problem does this solve?
This tool solves the problem of unverified and potentially vulnerable base container images being deployed to production. By running in the CI/CD pipeline, it acts as an automated security gate: it generates a Software Bill of Materials (SBOM) for an image, scans for vulnerabilities, calculates a risk score, and strictly blocks the pipeline (exits with a non-zero code) if any CRITICAL vulnerabilities are found.

## Which architecture does it target?
**Cloud-Native**. This solution is designed to protect environments where applications run in containers orchestrated by systems like Kubernetes and hosted on cloud platforms (e.g., AWS, GCP, Azure).

## What MITRE ATT&CK techniques does it address?
- **T1195.001**: Supply Chain Compromise: Software Dependencies
  *(Addresses the risk of malicious or vulnerable dependencies being packaged into base images from external registries).*
- **T1204.002**: User Execution: Malicious File
  *(By intercepting execution paths at the build level before the vulnerable image is deployed or executed by developers).*

## How do you run it?
To execute the tool against a Docker image, simply run the Python script passing the image name as an argument. Make sure the script is executable.

```bash
# Example: Scan the vulnerable nginx image (blocks on CRITICAL by default)
./scanner.py nginx:1.14

# Example: Run with a custom threshold (blocks on HIGH or CRITICAL)
./scanner.py nginx:alpine --threshold HIGH

# Alternatively, using the provided Makefile for the demo
make demo-vulnerable
make demo-patched
make demo-high
```

### Enterprise Logging & Artifacts
When run, the scanner automatically outputs structured JSON logs and saves the raw SBOM and Vulnerability Reports to the `logs/` directory for post-mortem analysis. It also emits **Common Event Format (CEF)** strings to standard output, making it instantly compatible with enterprise SIEM solutions (like Splunk, ArcSight).

## What dependencies does it have?
- **Syft**: A CLI tool for generating an SBOM from container images and filesystems.
- **Grype**: A vulnerability scanner for container images and filesystems.
- **Python 3.x**: To orchestrate the tools.
- **Python Packages**: `docker`, `requests` (installed via `pip install -r requirements.txt`).
- **Docker**: The Docker daemon must be running locally to pull and analyze the images.

## What are known limitations or gaps?
- **Local Tooling Dependency**: The script expects `syft` and `grype` to be installed and available in the system's `$PATH`. In a true CI environment, these would ideally be packaged as a single containerized tool to avoid host dependencies.
- **Vulnerability Context**: The risk score is purely based on severity. It does not determine if the vulnerability is actually exploitable in the context of our specific deployment (e.g., whether the vulnerable code path is ever reached).
