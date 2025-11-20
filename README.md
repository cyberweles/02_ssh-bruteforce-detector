# 02 — SSH Brute-Force Detector (Simple SOC Tool)

A lightweight, CLI-based tool for detecting suspicious SSH activity in
Linux authentication logs (`/var/log/auth.log`) — including enumeration,
invalid users, and pre-authentication disconnects.

This project demonstrates:
- log parsing,
- detection logic,
- counting attacker IPs,
- simple reporting,
- basic data preprocessing (Azure log cleanup),
all in a structured SOC/Blue Team workflow.

## 📂 Project Structure

```
02_ssh-bruteforce-detector/
├── 00_logs/
│   ├── auth_azure.log            # raw Azure RunCommand output
│   └── auth_azure_clean.log      # cleaned version (ready for detector)
├── 01_scripts/
│   ├── ssh_bruteforce_detector.py  # main detector
│   └── convert_azure_log.py        # helper to clean Azure logs
├── 02_results/
│   └── results.txt
└── README.md
```

## 🛠️ Tools Included

### 1. convert_azure_log.py
Cleans raw Azure output (usually returned as one long JSON-escaped string).

**Usage:**
```
python3 01_scripts/convert_azure_log.py --input 00_logs/auth_azure.log --output 00_logs/auth_azure_clean.log
```

### 2. ssh_bruteforce_detector.py
Parses auth.log, filters suspicious sshd entries, extracts IPs, counts attempts,
and prints a simple console report + a TXT summary.

**Usage:**
```
python3 01_scripts/ssh_bruteforce_detector.py --log-file 00_logs/auth_azure_clean.log --top 10
```

## 📘 What This Project Demonstrates (SOC Perspective)
- Acquiring logs even when SSH is down (Azure RunCommand)
- Understanding botnet enumeration patterns
- Pre-authentication SSH attempts
- Extracting attacker IPs
- Building a minimal detection pipeline in Python

## 🧠 Threat Intelligence Context (CTI)
SSH brute-force activity is one of the most common wide-net scanning
techniques used globally. Azure and other cloud platforms are
routinely scanned within minutes of deployment.

Sample logs in 00_logs/ come from a lab Azure VM used for training.

## 👤 Author
**cyberweles**  
GitHub: https://github.com/cyberweles
