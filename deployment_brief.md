# Deployment Brief

This brief describes how the Container Vulnerability Scanner would be deployed in a real-world company environment, transitioning it from a standalone CLI tool to an integrated security control within a cloud-native architecture.

## Target Integration
**Continuous Integration (CI) Pipeline Integration**

Rather than running manually via a local CLI, this tool is designed to be invoked automatically during the CI stage of a software delivery pipeline (e.g., GitHub Actions, GitLab CI, or Jenkins). It acts as a strict "Quality and Security Gate" between the application build phase and the container registry upload phase.

## Prerequisites
Before the tool can be deployed into the pipeline, the environment requires:
- A CI/CD runner equipped with Docker-in-Docker (DinD) capabilities to allow building and pulling images.
- Python 3.x available in the CI runner environment.
- Installation of the `syft` and `grype` binaries on the runner or packaged within a custom CI builder image.

## Deployment Steps
1. **Containerize the Tooling:** Instead of relying on host-level dependencies, the `scanner.py`, `syft`, and `grype` tools should be bundled into a lightweight, standalone "Security Scanner Docker Image".
2. **Pipeline Configuration:** The pipeline configuration (e.g., `.github/workflows/main.yml`) is modified to include a "Security Scan" stage immediately following the "Build Image" stage.
3. **Execution Parameterization:** The pipeline passes the dynamically generated image tag (e.g., `company/app:git-hash`) to the scanner image as an argument.

## Configuration & Operator Tuning
- The current default configuration strictly blocks pipelines if `CRITICAL` severity CVEs are discovered.
- **Future Tuning:** Operators could extend the CLI tool to accept a `--threshold` flag (e.g., `--threshold=HIGH`) or a `--ignore-list` to whitelist accepted risks (such as a CVE with no available patch that has been triaged and deemed non-exploitable).

## Observability & Day-2 Operations
- **Alerting:** When a pipeline is blocked, the exit code `1` automatically fails the CI job, alerting the developer via native platform notifications (e.g., GitHub PR comments or Slack integrations).
- **Updates:** The vulnerability databases utilized by Grype must be refreshed daily to detect newly published CVEs. This happens automatically when Grype is invoked, ensuring the latest threat data is used. False positives are managed by maintaining an explicit `.grype.yaml` ignore list within the repository's root.
