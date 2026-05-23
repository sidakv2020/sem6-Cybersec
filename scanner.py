#!/usr/bin/env python3
import argparse
import subprocess
import json
import sys
import os

import docker

def check_dependencies():
    """Ensure syft and grype are installed and available in PATH."""
    try:
        subprocess.run(["syft", "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["grype", "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        print("Error: Required tools 'syft' and 'grype' must be installed.")
        sys.exit(1)

def pull_image_with_docker_sdk(image_name):
    """Use the Docker SDK for Python to pull the image and show progress."""
    print(f"Connecting to Docker daemon to pull image: {image_name}...")
    try:
        client = docker.from_env()
        # Use low-level API to stream progress
        for line in client.api.pull(image_name, stream=True, decode=True):
            status = line.get('status', '')
            progress = line.get('progress', '')
            if progress:
                # Print progress on the same line
                print(f"\r{status} {progress}", end="", flush=True)
            elif status:
                print(f"\n{status}", end="", flush=True)
        print("\nSuccessfully pulled the image.")
    except docker.errors.DockerException as e:
        print(f"\nDocker SDK error: {e}")
        print("Ensure the Docker daemon is running and you have permissions.")
        sys.exit(1)

def run_syft(image_name):
    """Run syft to generate an SBOM."""
    print(f"Generating SBOM for {image_name} using Syft...")
    try:
        # We do not capture stderr so progress bars (if any) show on the console
        result = subprocess.run(
            ["syft", image_name, "-o", "json"],
            check=True, stdout=subprocess.PIPE, text=True
        )
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as e:
        print(f"Syft error: Process exited with code {e.returncode}")
        sys.exit(1)

def run_grype(sbom_json):
    """Run grype to scan the SBOM for vulnerabilities."""
    print("Scanning SBOM for vulnerabilities using Grype (this may take a moment to update the vulnerability database on the first run)...")
    try:
        # Write SBOM to temporary file
        with open("temp_sbom.json", "w") as f:
            json.dump(sbom_json, f)
            
        result = subprocess.run(
            ["grype", "sbom:temp_sbom.json", "-o", "json"],
            check=True, stdout=subprocess.PIPE, text=True
        )
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as e:
        print(f"Grype error: Process exited with code {e.returncode}")
        sys.exit(1)
    finally:
        if os.path.exists("temp_sbom.json"):
            os.remove("temp_sbom.json")

def process_vulnerabilities(grype_output):
    """Process Grype output and check for critical vulnerabilities."""
    matches = grype_output.get("matches", [])
    critical_count = 0
    high_count = 0
    
    print("\n--- Vulnerability Report ---")
    for match in matches:
        vuln = match.get("vulnerability", {})
        severity = vuln.get("severity", "Unknown")
        pkg = match.get("artifact", {}).get("name", "Unknown")
        pkg_version = match.get("artifact", {}).get("version", "Unknown")
        cve_id = vuln.get("id", "Unknown")
        
        if severity.lower() == "critical":
            critical_count += 1
            print(f"[CRITICAL] {pkg} ({pkg_version}) - {cve_id}")
        elif severity.lower() == "high":
            high_count += 1
            print(f"[HIGH] {pkg} ({pkg_version}) - {cve_id}")
            
    print("\n--- Summary ---")
    print(f"Total vulnerabilities: {len(matches)}")
    print(f"Critical: {critical_count}")
    print(f"High: {high_count}")
    
    # Calculate a simple risk score: (Critical * 10) + (High * 5)
    risk_score = (critical_count * 10) + (high_count * 5)
    print(f"Calculated Risk Score: {risk_score}")
    
    if critical_count > 0:
        print("\n[BLOCKED] CI Pipeline blocked due to CRITICAL vulnerabilities.")
        sys.exit(1)
    else:
        print("\n[PASSED] No CRITICAL vulnerabilities found. CI Pipeline may proceed.")
        sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Container Image Vulnerability Scanner")
    parser.add_argument("image", help="Docker image to scan (e.g., nginx:1.14)")
    args = parser.parse_args()
    
    check_dependencies()
    pull_image_with_docker_sdk(args.image)
    sbom = run_syft(args.image)
    vuln_report = run_grype(sbom)
    process_vulnerabilities(vuln_report)

if __name__ == "__main__":
    main()
