# Architecture Diagram

This diagram illustrates where the Container Vulnerability Scanner fits into a Cloud-Native CI/CD pipeline architecture.

```mermaid
flowchart TD
    subgraph Developer["Developer Workstation"]
        A[Write Code] --> B[Commit to Repo]
    end

    subgraph CI_Pipeline["CI/CD Pipeline (GitHub Actions / GitLab CI)"]
        B --> C[Build Docker Image]
        
        subgraph Security_Gate["Security Gate (Our Tool)"]
            C --> D{Scanner Run}
            D -->|SBOM Gen| E[Syft]
            E -->|Scan| F[Grype]
            F -->|Score| G{Are there CRITICAL CVEs?}
        end
        
        G -- YES --> H[Block Pipeline (Exit 1) & Alert]
        G -- NO --> I[Pass Pipeline (Exit 0)]
        
        I --> J[Push Image to Registry]
    end

    subgraph Target_Environment["Cloud-Native Deployment (Kubernetes)"]
        J --> K[Deploy Image to K8s Cluster]
        K --> L[Running Pods]
    end
    
    style Security_Gate fill:#ffe6e6,stroke:#ff0000,stroke-width:2px
    style H fill:#ff4d4d,color:#fff
    style I fill:#4dff4d,color:#000
```
