# DockerPulse 🚀

**DockerPulse** is an AI-powered, Cloud-Native CLI tool designed to diagnose, secure, and optimize Docker images and Kubernetes workloads. Inspired by the philosophy of **K8GPT**, DockerPulse leverages Local LLMs and the **Model Context Protocol (MCP)** to transform raw security reports into actionable, optimized infrastructure code.

---

## ✨ Key Features

- **🔍 Intelligent Security Remediation**: Integrates with **Trivy** to identify CVEs and automatically generates patched Dockerfiles.
- **⚖️ Layer & Size Optimization**: Analyzes image history to implement **Multi-stage builds**, reducing footprint by up to 90%.
- **🛡️ Hardening-as-Code**: Detects anti-patterns (root users, missing healthchecks, heavy base images) and applies industry-standard hardening.
- **🤖 Local-First Intelligence**: Powered by **Ollama** (DeepSeek-Coder / Phi-3), ensuring your Dockerfiles and secrets never leave your infrastructure.
- **🔌 MCP-Native Architecture**: Uses the Model Context Protocol to bridge the gap between LLMs and local system tools (Docker, Trivy, Filesystem).
- **☸️ Kubernetes Alignment**: Suggests `resources.limits` and `requests` based on the optimized container profile.

---

## 🏗️ Technical Architecture

DockerPulse operates on a **"Scan → Enrich → Heal"** loop, utilizing a modular architecture:

### Architecture Diagram (Mermaid)

```mermaid
graph TD
    User((Developer)) -->|CLI Command| CLI[DockerPulse CLI]
    
    subgraph "DockerPulse Engine (MCP Host)"
        CLI --> Engine[Python Orchestrator / LangChain]
    end
    
    subgraph "MCP Server (Context Providers)"
        Engine -->|MCP Protocol| MCPServer[DockerPulse MCP Server]
        MCPServer -->|Runs| Trivy[Trivy Scanner]
        MCPServer -->|Runs| Docker[Docker Engine]
        MCPServer -->|Reads| Files[(Dockerfiles / K8s Manifests)]
    end
    
    subgraph "Inference Layer (Local AI)"
        Engine -->|OpenAI-Compatible API| Ollama[Ollama / DeepSeek-Coder]
    end

    Trivy -->|JSON Report| MCPServer
    Docker -->|Build Logs| MCPServer
    MCPServer -->|Enriched Context| Engine
    Engine -->|Structured Prompt| Ollama
    Ollama -->|Optimization Strategy| Engine
    Engine -->|Output Fix / PR| User
```

## 🛠️ Tech Stack & AI Concepts

### **AI Core**
* **Inference Engine**: [Ollama](https://ollama.ai/)
* **Primary Model**: `deepseek-coder:6.7b` (optimized for code syntax and shell commands).
* **Fallback Model**: `phi3` (2.3GB - for resource-constrained environments).
* **Orchestration**: Python + LangChain.

### **Key AI Concepts**
* **Model Context Protocol (MCP)**: Decouples tool execution from the LLM, allowing the model to "request" scans or file reads dynamically.
* **Self-Healing Loop**: The engine attempts to build the suggested Dockerfile. If it fails, the error logs are fed back into the LLM for automatic correction.
* **Few-Shot Prompting**: Uses curated examples of "Dirty vs. Optimized" Dockerfiles to maintain high-quality output.

---

## 📂 Project Structure

This project follows standard Python packaging and SRE tool conventions (referencing `.gitignore` for environment and cache exclusions):

```text
docker-pulse/
├── src/
│   ├── main.py             # CLI Entrypoint (Typer/Cobra)
│   ├── mcp_server.py       # MCP Server exposing Trivy/Docker tools
│   ├── engine.py           # LLM logic and Self-Healing loops
│   └── utils/              # Security report parsers
├── examples/               # "Dirty" Dockerfiles for testing
├── tests/                  # Unit and Integration tests
├── pyproject.toml          # Dependency management (UV/Poetry)
└── README.md               # Product documentation

## 🚀 Getting Started

### Prerequisites
1.  **Ollama**: Install and run `ollama serve`.
2.  **Model**: `ollama pull deepseek-coder:6.7b`.
3.  **Trivy**: Ensure Trivy is installed and accessible in your system PATH.
4.  **Python**: Version 3.10 or higher.
