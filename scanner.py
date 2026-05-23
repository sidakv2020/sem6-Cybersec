#!/usr/bin/env python3
import argparse
import subprocess
import json
import sys
import os
import logging
import time

import docker

def setup_logging():
    """Configure structured JSON logging to a file."""
    if not os.path.exists("logs"):
        os.makedirs("logs")
        
    logger = logging.getLogger("ContainerScanner")
    logger.setLevel(logging.INFO)
    
    # File handler for JSON structured logs
    fh = logging.FileHandler("logs/scanner_audit.log")
    fh.setLevel(logging.INFO)
    
    # Simple JSON formatter
    formatter = logging.Formatter('{"timestamp": "%(asctime)s", "level": "%(levelname)s", "message": "%(message)s"}')
    fh.setFormatter(formatter)
    logger.addHandler(fh)
    
    return logger

def check_dependencies(logger):
    """Ensure syft and grype are installed and available in PATH."""
    try:
        subprocess.run(["syft", "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["grype", "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        msg = "Required tools 'syft' and 'grype' must be installed."
        logger.error(msg)
        print(f"Error: {msg}")
        sys.exit(1)

def pull_image_with_docker_sdk(image_name, logger):
    """Use the Docker SDK for Python to pull the image and show progress."""
    print(f"Connecting to Docker daemon to pull image: {image_name}...")
    logger.info(f"Initiated pull for image: {image_name}")
    try:
        client = docker.from_env()
        for line in client.api.pull(image_name, stream=True, decode=True):
            status = line.get('status', '')
            progress = line.get('progress', '')
            if progress:
                print(f"\r{status} {progress}", end="", flush=True)
            elif status:
                print(f"\n{status}", end="", flush=True)
        print("\nSuccessfully pulled the image.")
        logger.info(f"Successfully pulled image: {image_name}")
    except docker.errors.DockerException as e:
        print(f"\nDocker SDK error: {e}")
        print("Ensure the Docker daemon is running and you have permissions.")
        logger.error(f"Failed to pull image {image_name}: {e}")
        sys.exit(1)

def run_syft(image_name, logger):
    """Run syft to generate an SBOM and save it to logs/."""
    print(f"Generating SBOM for {image_name} using Syft...")
    logger.info(f"Generating SBOM for {image_name}")
    try:
        result = subprocess.run(
            ["syft", image_name, "-o", "json"],
            check=True, stdout=subprocess.PIPE, text=True
        )
        sbom_json = json.loads(result.stdout)
        
        # Save SBOM artifact
        safe_name = image_name.replace(":", "_").replace("/", "_")
        artifact_path = f"logs/sbom_{safe_name}.json"
        with open(artifact_path, "w") as f:
            json.dump(sbom_json, f, indent=2)
        logger.info(f"Saved SBOM artifact to {artifact_path}")
        
        return sbom_json
    except subprocess.CalledProcessError as e:
        print(f"Syft error: Process exited with code {e.returncode}")
        logger.error(f"Syft failed with code {e.returncode}")
        sys.exit(1)

def run_grype(sbom_json, image_name, logger):
    """Run grype to scan the SBOM for vulnerabilities and save report to logs/."""
    print("Scanning SBOM for vulnerabilities using Grype (this may take a moment to update the vulnerability database on the first run)...")
    logger.info("Scanning SBOM with Grype")
    try:
        with open("temp_sbom.json", "w") as f:
            json.dump(sbom_json, f)
            
        result = subprocess.run(
            ["grype", "sbom:temp_sbom.json", "-o", "json"],
            check=True, stdout=subprocess.PIPE, text=True
        )
        vuln_report = json.loads(result.stdout)
        
        # Save Grype artifact
        safe_name = image_name.replace(":", "_").replace("/", "_")
        artifact_path = f"logs/vuln_report_{safe_name}.json"
        with open(artifact_path, "w") as f:
            json.dump(vuln_report, f, indent=2)
        logger.info(f"Saved Vulnerability Report artifact to {artifact_path}")
        
        return vuln_report
    except subprocess.CalledProcessError as e:
        print(f"Grype error: Process exited with code {e.returncode}")
        logger.error(f"Grype failed with code {e.returncode}")
        sys.exit(1)
    finally:
        if os.path.exists("temp_sbom.json"):
            os.remove("temp_sbom.json")

def generate_cef(cve_id, severity, package, version):
    """Generate a SIEM-compatible Common Event Format (CEF) string."""
    # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
    # Map severity to CEF severity scale (0-10)
    cef_sev = 10 if severity.lower() == "critical" else 7 if severity.lower() == "high" else 4
    msg = f"msg=Vulnerable package {package} version {version}"
    return f"CEF:0|Hackathon|ContainerScanner|1.0|{cve_id}|Vulnerability Detected|{cef_sev}|{msg}"

def process_vulnerabilities(grype_output, threshold, logger):
    """Process Grype output, log CEF events, and enforce pipeline gates."""
    matches = grype_output.get("matches", [])
    critical_count = 0
    high_count = 0
    medium_count = 0
    
    print("\n--- Vulnerability Report & SIEM CEF Output ---")
    for match in matches:
        vuln = match.get("vulnerability", {})
        severity = vuln.get("severity", "Unknown").upper()
        pkg = match.get("artifact", {}).get("name", "Unknown")
        pkg_version = match.get("artifact", {}).get("version", "Unknown")
        cve_id = vuln.get("id", "Unknown")
        
        if severity == "CRITICAL":
            critical_count += 1
            cef = generate_cef(cve_id, severity, pkg, pkg_version)
            print(f"[CRITICAL] {cve_id} in {pkg} ({pkg_version}) -> {cef}")
            logger.info(f"SIEM ALERT: {cef}")
        elif severity == "HIGH":
            high_count += 1
            cef = generate_cef(cve_id, severity, pkg, pkg_version)
            print(f"[HIGH] {cve_id} in {pkg} ({pkg_version}) -> {cef}")
            logger.info(f"SIEM ALERT: {cef}")
        elif severity == "MEDIUM":
            medium_count += 1
            
    print("\n--- Summary ---")
    print(f"Total vulnerabilities: {len(matches)}")
    print(f"Critical: {critical_count}")
    print(f"High: {high_count}")
    print(f"Medium: {medium_count}")
    
    risk_score = (critical_count * 10) + (high_count * 5)
    print(f"Calculated Risk Score: {risk_score}")
    logger.info(f"Scan complete. Total: {len(matches)}, Critical: {critical_count}, High: {high_count}, Risk Score: {risk_score}")
    
    # Evaluate threshold blocking
    should_block = False
    block_reason = ""
    
    if threshold == "CRITICAL" and critical_count > 0:
        should_block = True
        block_reason = f"Found {critical_count} CRITICAL vulnerabilities (Threshold: CRITICAL)"
    elif threshold == "HIGH" and (critical_count > 0 or high_count > 0):
        should_block = True
        block_reason = f"Found {critical_count} CRITICAL and {high_count} HIGH vulnerabilities (Threshold: HIGH)"
        
    if should_block:
        print(f"\n[BLOCKED] CI Pipeline blocked. Reason: {block_reason}")
        logger.error(f"Pipeline BLOCKED. Reason: {block_reason}")
        sys.exit(1)
    else:
        print(f"\n[PASSED] CI Pipeline passed. Constraints for threshold '{threshold}' met.")
        logger.info(f"Pipeline PASSED. Threshold: {threshold}")
        sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Enterprise Container Image Vulnerability Scanner")
    parser.add_argument("image", help="Docker image to scan (e.g., nginx:1.14)")
    parser.add_argument("--threshold", choices=["HIGH", "CRITICAL", "NONE"], default="CRITICAL", 
                        help="Severity threshold to block the CI pipeline (default: CRITICAL)")
    args = parser.parse_args()
    
    logger = setup_logging()
    logger.info("=== Started Container Scanner Run ===")
    
    check_dependencies(logger)
    pull_image_with_docker_sdk(args.image, logger)
    sbom = run_syft(args.image, logger)
    vuln_report = run_grype(sbom, args.image, logger)
    process_vulnerabilities(vuln_report, args.threshold, logger)

if __name__ == "__main__":
    main()
