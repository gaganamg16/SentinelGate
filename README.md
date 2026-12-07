<div align="center">

# 🛡️ SentinelGate

### Adaptive API Security Against Invisible Attacks

**An intelligent, behaviour-based API gateway designed to detect and mitigate sophisticated API attacks.**

![Python](https://img.shields.io/badge/Python-3.14-blue?logo=python)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-scikit--learn-orange)
![API Security](https://img.shields.io/badge/Domain-API%20Security-red)
![Project](https://img.shields.io/badge/Project-SHE%20NOVA-purple)

**Detect • Analyse • Protect • Adapt**

</div>

---

## 🚀 About SentinelGate

Modern APIs face increasingly sophisticated attacks that traditional rate-limiting systems may fail to detect.

Attackers can distribute requests across multiple IP addresses, imitate legitimate users, and operate at low request rates to avoid detection.

**SentinelGate** addresses this challenge through behaviour-based API security.

Rather than analysing request counts alone, it evaluates client behaviour, endpoint costs, request patterns, and suspicious campaign activity to make adaptive security decisions.

## ⚠️ Problem Statement

Traditional API protection mechanisms struggle with:

- Distributed bot attacks
- Low-and-slow attacks
- Credential stuffing
- Resource-intensive API requests
- Coordinated malicious clients operating across multiple IP addresses

A request can appear harmless individually while being part of a larger coordinated attack.

## 💡 Our Solution

SentinelGate works as an intelligent security layer between API clients and the target application.

It analyses incoming requests, evaluates suspicious behaviour, and applies an appropriate security response.

### Adaptive Security Responses

| Risk assessment | Action |
|---|---|
| Low risk | Allow the request |
| Suspicious activity | Slow down the client |
| Higher risk | Apply Proof-of-Work challenge |
| Malicious activity | Block the request |

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[API Clients] --> B[SentinelGate Gateway]

    B --> C[Request Analysis]

    C --> D[Client Fingerprinting]
    C --> E[Endpoint Cost Analysis]
    C --> F[Behaviour Detection]

    D --> G[Risk Evaluation]
    E --> G
    F --> G

    G --> H{Security Decision}

    H -->|Low Risk| I[Allow]
    H -->|Suspicious| J[Slow / Tarpit]
    H -->|Higher Risk| K[Proof of Work]
    H -->|Malicious| L[Block]

    I --> M[Target API]
    J --> M
    K --> M

    G --> N[Live Security Dashboard]
    L --> O[Security Alerts]
```

## ✨ Key Features

**1. Behaviour-Based Detection**

Analyses client behaviour and request patterns to identify suspicious activity beyond simple request-count limits.

**2. Machine Learning-Based Analysis**

Uses Isolation Forest and DBSCAN for anomaly and suspicious campaign analysis.

**3. Client Fingerprinting**

Uses client request characteristics and fingerprinting techniques to identify recurring activity.

**4. Adaptive Rate Protection**

Applies different security responses depending on evaluated risk.

**5. Proof-of-Work Challenge**

Adds a computational challenge for suspicious clients.

**6. Live Security Dashboard**

Provides visibility into gateway activity, traffic, alerts, and security events.

**7. Attack Simulation**

Includes an attack simulator to evaluate gateway behaviour under different attack scenarios.

**8. Benchmarking**

Compares SentinelGate's prototype performance against a traditional rate-limiting approach.

## 🧠 Machine Learning Approach

SentinelGate incorporates two machine-learning techniques:

| Algorithm | Purpose |
|---|---|
| Isolation Forest | Identifying unusual behaviour and potential anomalies |
| DBSCAN | Identifying clusters of related client activity |

These techniques contribute to identifying suspicious patterns that may not be visible through individual request counts.

## 🛠️ Technology Stack

| Technology | Application |
|---|---|
| Python | Core backend implementation |
| NumPy | Numerical operations |
| Scikit-learn | Machine learning |
| Asyncio | Asynchronous request handling |
| SHA-256 | Hash-based operations |
| HTML, CSS, JavaScript | Dashboard interface |
| HTTP | API communication |
| Server-Sent Events (SSE) | Live dashboard updates |

## 📊 Benchmark Results

The following results were obtained from controlled prototype simulations.

### Legitimate Users Served

| Attack Scenario | Traditional Gateway | SentinelGate |
|---|---:|---:|
| Botnet (150 IPs) | 6.9% | 87.5% |
| Stealth (200 IPs) | 81.4% | 100% |
| Credential Stuffing | 100% | 100% |

### Botnet Traffic Reaching Backend

| Gateway | Traffic Reaching Backend |
|---|---:|
| Traditional Gateway | 100% |
| SentinelGate | 13% |

These results demonstrate the prototype's behaviour under the tested scenarios. They are simulation results, not production security guarantees.

## 📂 Project Structure

```text
SentinelGate/
│
├── sentinelgate/
│   │
│   ├── attack/
│   │   └── simulator.py
│   │
│   ├── common/
│   │   └── miniweb.py
│   │
│   ├── gateway/
│   │   ├── alerts.py
│   │   ├── config.py
│   │   ├── detector.py
│   │   ├── engine.py
│   │   ├── features.py
│   │   ├── fingerprint.py
│   │   ├── main.py
│   │   ├── metrics.py
│   │   └── pow.py
│   │
│   ├── target_app/
│   │   └── server.py
│   │
│   ├── tests/
│   │   └── test_core.py
│   │
│   ├── benchmark.py
│   ├── requirements.txt
│   └── run_demo.py
│
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or above
- Git
- Windows, Linux, or macOS

### 1. Clone the Repository

```bash
git clone https://github.com/gaganamg16/SentinelGate.git
```

### 2. Navigate to the Project

```bash
cd SentinelGate
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Environment

**Windows PowerShell**

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r sentinelgate/requirements.txt
```

### 6. Run SentinelGate

```bash
cd sentinelgate
python run_demo.py
```

### 7. Open the Dashboard

Visit:

`http://localhost:8080/`

The dashboard allows you to observe the running gateway demonstration.

## 🔮 Future Enhancements

- Redis-backed shared state for distributed deployment
- Multi-node gateway scaling
- Stronger client identification techniques
- Production-grade authentication and access controls
- Evaluation using larger real-world traffic datasets

## 👩‍💻 Team

### SHE NOVA Hackathon Team

- **Gagana M G**
- **Kala S P**
- **Suhasini H N**
- **Meenaz**

---

<div align="center">

## 🛡️ SentinelGate

**Smarter API Protection. Behaviour-Based Security. Adaptive Defence.**

*Building a safer and more intelligent API ecosystem.*

</div>

