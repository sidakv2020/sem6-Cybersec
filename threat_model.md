# Threat Model: Container Vulnerability Scanner

## Context
Engineering teams pull base Docker images from public repositories (like Docker Hub) to build their microservices. These base images often contain hundreds of pre-installed OS packages and language-specific dependencies. Without proper scanning, there is no visibility into whether these dependencies contain publicly known vulnerabilities (CVEs). 

## Threat Scenario
An adversary discovers a critical vulnerability in a widely-used OS library (e.g., OpenSSL or glibc) that is packaged inside an older base image (e.g., `nginx:1.14`). Since the CI/CD pipeline lacks a security gate, the vulnerable image is successfully built and deployed to the production Kubernetes cluster. The adversary then crafts a malicious request to the cloud-native application, exploiting the unpatched dependency to achieve Remote Code Execution (RCE) or escalate privileges inside the container, ultimately leading to a container escape or lateral movement.

## MITRE ATT&CK Mapping
Our solution mitigates risks associated with the following MITRE ATT&CK tactics and techniques:

### Primary Technique Addressed
- **T1195.001 - Supply Chain Compromise: Software Dependencies**
  - **Description**: Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. In our context, pulling a vulnerable dependency implicitly introduces a compromise path.
  - **Mitigation**: Our scanner generates a precise SBOM and cross-references it against CVE databases *before* deployment, acting as a preventative control.

### Secondary Techniques Prevented
- **T1204.002 - User Execution: Malicious File**
  - By intercepting execution paths at the build level, we prevent developers or automated systems from inadvertently executing a vulnerable container payload in a staging or production environment.
- **T1068 - Exploitation for Privilege Escalation**
  - Many vulnerable dependencies are exploited to gain higher privileges within the container. Blocking critical CVEs directly reduces the available attack surface for privilege escalation.
- **T1190 - Exploit Public-Facing Application**
  - If the container hosts a web server (like nginx), patching or blocking known vulnerabilities prevents external attackers from compromising the public-facing application.

## Residual Risk
While this tool prevents known CVEs from being deployed, it does **not** protect against zero-day vulnerabilities (which have no CVE assigned yet) or runtime threats (e.g., an attacker exploiting a misconfiguration post-deployment). Continuous runtime monitoring is recommended to complement this CI/CD scanner.
