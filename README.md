\# 🛡️ SentinelGate

\### An Adaptive API Gateway Against Invisible Attacks on APIs



SentinelGate is a behaviour-based API security gateway designed to detect and mitigate sophisticated API attacks that traditional rate-limiting systems may overlook.



Instead of relying only on request counts, SentinelGate analyses client behaviour, endpoint costs, request patterns and suspicious campaign activity.



\---



\## 🚨 Problem Statement



Traditional API protection systems often struggle with:



\- Distributed bot attacks

\- Low-and-slow attacks

\- Credential stuffing

\- Resource-intensive API requests

\- Coordinated malicious clients operating across multiple IP addresses



These attacks can appear like normal user activity and bypass basic rate-limiting mechanisms.



\## 💡 Our Solution



SentinelGate introduces an adaptive reverse-proxy gateway that evaluates incoming API traffic and applies risk-based protection.



\### Key Features



\- \*\*Cost-Aware Budgets:\*\* Assign different resource costs to API endpoints.

\- \*\*Client Fingerprinting:\*\* Identify inconsistencies in client request headers.

\- \*\*Behavioural Machine Learning:\*\* Use Isolation Forest to detect unusual traffic patterns.

\- \*\*Campaign Detection:\*\* Apply DBSCAN clustering to identify coordinated suspicious clients.

\- \*\*Progressive Mitigation:\*\* Allow, throttle, challenge or block requests based on risk.

\- \*\*Proof of Work:\*\* Use SHA-256-based challenges.

\- \*\*Live Dashboard:\*\* Monitor traffic, security events and incidents.

\- \*\*Attack Simulation:\*\* Simulate legitimate and suspicious traffic patterns.

\- \*\*Benchmarking:\*\* Compare SentinelGate against a traditional rate limiter.



\## 🏗️ System Architecture



```text

&#x20;      API CLIENTS

&#x20;           |

&#x20;           v

&#x20;    SENTINELGATE

&#x20;           |

&#x20;    +------+------+

&#x20;    |      |      |

&#x20;  Budget Fingerprint ML

&#x20;    |      |      |

&#x20;    +------+------+

&#x20;           |

&#x20;     Risk Evaluation

&#x20;           |

&#x20;    +------+------+------+

&#x20;    |      |      |      |

&#x20;  Allow  Throttle Challenge Block

&#x20;           |

&#x20;           v

&#x20;       TARGET API

&#x20;           |

&#x20;           v

&#x20;      Live Dashboard

&#x20;      Incident Reports

```



\### Request Processing Workflow



1\. Receive incoming API requests.

2\. Extract behavioural and request features.

3\. Evaluate endpoint costs and client fingerprints.

4\. Detect unusual behaviour using machine learning.

5\. Identify suspicious client campaigns.

6\. Calculate risk and apply an appropriate response.

7\. Forward permitted requests to the protected backend.



\## 🧠 Machine Learning



SentinelGate uses two machine learning techniques:



| Algorithm | Purpose |

|---|---|

| Isolation Forest | Detect anomalous request behaviour |

| DBSCAN | Group suspicious clients into campaigns |



These techniques help identify unusual behaviour that simple request-count thresholds may miss.



\## 🛠️ Technology Stack



\- Python

\- NumPy

\- Scikit-learn

\- Asyncio

\- HTML

\- CSS

\- JavaScript

\- HTTP

\- Server-Sent Events (SSE)

\- SHA-256



\## 📂 Project Structure



```text

SentinelGate/

│

├── sentinelgate/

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

│   │   ├── pow.py

│   │   └── static/

│   │       └── dashboard.html

│   │

│   ├── target\_app/

│   │   └── server.py

│   │

│   ├── tests/

│   │   └── test\_core.py

│   │

│   ├── benchmark.py

│   ├── requirements.txt

│   └── run\_demo.py

│

├── README.md

└── .gitignore

```



\## ⚙️ Installation and Setup



\### 1. Clone the repository



```bash

git clone https://github.com/gaganamg16/SentinelGate.git

```



\### 2. Navigate into the project



```bash

cd SentinelGate/sentinelgate

```



\### 3. Create a virtual environment



```bash

python -m venv venv

```



\### 4. Activate the environment



Windows PowerShell:



```powershell

.\\venv\\Scripts\\Activate.ps1

```



\### 5. Install dependencies



```bash

pip install -r requirements.txt

```



\### 6. Run SentinelGate



```bash

python run\_demo.py

```



Open your browser:



http://localhost:8080/



\## 🧪 Testing



Run the test suite:



```bash

python -m unittest discover -s tests -v

```



\## 📊 Prototype Evaluation



Our simulated prototype benchmarks compare SentinelGate with a naive fixed rate limiter.



| Attack Scenario | Naive Limiter | SentinelGate |

|---|---:|---:|

| Botnet – 150 IPs | 6.9% | 87.5% |

| Stealth – 200 IPs | 81.4% | 100% |

| Credential Stuffing | 100% | 100% |



These are simulated prototype results, not production performance guarantees.



\## 🔮 Future Enhancements



\- Redis-backed shared state

\- Multi-node gateway scaling

\- Stronger TLS-level fingerprinting

\- Production-grade authentication and access controls

\- Evaluation using larger real-world traffic datasets



\## 👩‍💻 Team



Developed as part of the SHE NOVA Hackathon.



\- Gagana M G

\- Kala S P

\- Suhasini H N

\- Meenaz



\## 🎯 Project Vision



Our goal is to make API security smarter by identifying suspicious behaviour rather than simply counting requests.



\*\*SentinelGate – Detect Behaviour. Protect APIs. Stop Invisible Attacks.\*\*

