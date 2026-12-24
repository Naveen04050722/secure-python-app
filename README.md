# 🔐 Secure Python Authentication System | Wazuh SIEM Integration

A security-focused Python authentication application demonstrating secure credential management, multi-factor authentication, brute-force protection, security event logging, and real-time security monitoring using Wazuh SIEM.

This project combines **application security (AppSec), offensive security testing, and defensive security monitoring** to demonstrate a practical Purple Team workflow.

[![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)](https://www.python.org/)
[![SQLite](https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite)](https://www.sqlite.org/)
[![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-1677C8)](https://wazuh.com/)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?logo=linux)](https://www.kali.org/)

---

## 📌 Project Overview

The Secure Python Authentication System is a command-line application designed to demonstrate secure authentication practices and protection against common authentication attacks.

It implements password hashing, TOTP-based two-factor authentication, login attempt restrictions, account lockout, input validation, SQLite persistence, and security event logging.

The application is integrated with Wazuh SIEM to collect and analyze security events, detect suspicious authentication activity, and generate security alerts through custom detection rules.

### 🎯 Project Objectives

- Implement secure password storage and authentication.
- Protect accounts against repeated failed login attempts.
- Implement time-based one-time password (TOTP) authentication.
- Apply rate limiting and account lockout controls.
- Generate security logs for authentication events.
- Integrate application logs with Wazuh SIEM.
- Develop and validate custom detection rules.
- Map detected activity to MITRE ATT&CK.

---

## 🛡️ Security Features

| Feature | Implementation |
|---|---|
| Password hashing | Scrypt with per-user random salt |
| Password storage | Hashes instead of plaintext passwords |
| Two-factor authentication | TOTP-based 2FA |
| Rate limiting | 20 attempts per source per 60 seconds |
| Account lockout | 5 failed attempts, 300-second lockout |
| Authentication errors | Generic login error messages |
| Database | SQLite |
| Input validation | Registration and authentication validation |
| Security logging | Application security event logging |
| SIEM integration | Wazuh agent and Wazuh Manager |

### 1. Secure Password Hashing

Passwords are protected using Python's `hashlib.scrypt`.

Configuration:

- Algorithm: Scrypt
- N: 2^14
- r: 8
- p: 1
- Derived key length: 32 bytes
- Random salt: 16 bytes per user

Passwords are not stored in plaintext.

### 2. Two-Factor Authentication (2FA)

The application supports TOTP-based two-factor authentication.

Authentication involves:
1. User registration.
2. Password verification.
3. TOTP enrollment.
4. Verification using a time-based one-time password.

### 3. Brute-Force Protection

The application implements two protective mechanisms:

**Rate limiting**
- Maximum 20 authentication attempts per source within 60 seconds.
- Further attempts are rejected when the configured limit is exceeded.

**Account lockout**
- Account lockout after 5 failed authentication attempts.
- Lockout duration: 300 seconds.

### 4. Generic Authentication Errors

The application returns generic authentication failure messages to avoid unnecessarily revealing whether a username exists.

### 5. SQLite Database

SQLite provides persistent storage for application authentication data.

Local database files are excluded from the Git repository.

### 6. Security Event Logging

The application generates security events for authentication activity.

Example log entries:

```text
WARNING security event=login username=testuser success=False detail=bad_password

INFO security event=login username=testuser success=True detail=

WARNING security event=lockout username=testuser success=False detail=too_many_failures
```

These logs provide the input for SIEM monitoring and detection.

---

## 🏗️ Wazuh SIEM Integration

The application is integrated with a Wazuh monitoring environment.

### Architecture

```text
             Kali Linux
        Secure Python Application
                  |
                  v
             secure_app.log
                  |
                  v
             Wazuh Agent
                  |
                  | Security Events
                  v
        Ubuntu Server - Wazuh Manager
                  |
                  v
          Custom Detection Rules
                  |
                  v
           Wazuh Security Alerts
                  |
                  v
           Security Monitoring
```

### Lab Environment

| Component | Environment |
|---|---|
| Application host | Kali Linux |
| Application | Secure Python Authentication System |
| Log source | secure_app.log |
| SIEM agent | Wazuh Agent 4.14.11 |
| SIEM manager | Ubuntu Server |
| SIEM platform | Wazuh 4.14.11 |
| Detection rules | Custom Wazuh rules |
| Attack simulation | Controlled authentication testing |

### Custom Wazuh Detection Rules

The following custom rules were developed for application security monitoring.

| Rule ID | Detection | Level |
|---|---|---:|
| 100110 | Application authentication events | 5 |
| 100111 | Account lockout events | 10 |
| 100112 | Failed authentication attempts | 7 |
| 100113 | Five failed authentication events within 120 seconds | 10 |

### Detection Rule Details

**Rule 100110 – Authentication Monitoring**

Detects authentication events generated by the Secure Python Application.

**Rule 100111 – Account Lockout Detection**

Identifies account lockout events generated after repeated unsuccessful authentication attempts.

**Rule 100112 – Failed Authentication Detection**

Identifies unsuccessful authentication events.

**Rule 100113 – Repeated Failed Authentication Detection**

Detects five matching failed authentication events within a 120-second timeframe.

MITRE ATT&CK mapping:

- Tactic: Credential Access
- Technique: T1110 – Brute Force

**Detection limitation:** Rule 100113 counts matching events within the configured timeframe. It does not establish that all events belong to the same username.

### SIEM Validation

- Custom detection rules validated using Wazuh Logtest.
- Application log collection confirmed by the Wazuh agent.
- Live authentication alert confirmed in Wazuh.
- Account lockout and repeated failed-login rule behavior tested using Wazuh Logtest.

---

## 🧪 Security Testing

The project includes testing and controlled demonstrations of authentication security controls.

| Test | Expected security behavior |
|---|---|
| Unit tests | Validate application functionality |
| Password hashing | Verify password hashes instead of plaintext |
| Failed authentication | Reject invalid credentials |
| Account lockout | Block authentication after repeated failures |
| Rate limiting | Reject attempts exceeding the configured threshold |
| 2FA enrollment | Generate TOTP enrollment information |
| 2FA authentication | Verify time-based one-time passwords |
| Security logging | Record authentication events |
| Wazuh monitoring | Collect and analyze application events |
| Brute-force detection | Detect repeated failed-login events |

### Rate-Limit Demonstration

A separate test script, `test_rate_limit.py`, simulates 21 login attempts from the same source.

Observed result:

```text
Attempt 20: invalid username or password
Attempt 21: too many attempts, try again later
```

The 21st attempt was rejected with:

```text
security event=login username=testuser21 success=False detail=rate_limited
```

---

## 📸 Project Evidence

The following screenshots document application security testing, authentication controls, and SIEM integration.

### Application Security Evidence

**01. Unit Testing**

![Unit Testing](evidence/01-unit-tests.png)

**02. Password Hashing**

![Password Hashing](evidence/02-password-hashing.png)

**03. Failed Login**

![Failed Login](evidence/03-failed-login.png)

**04. Account Lockout**

![Account Lockout](evidence/04-account-lockout.png)

**05. Rate Limiting**

![Rate Limiting](evidence/05-rate-limit.png)

**06. 2FA Enrollment**

![2FA Enrollment](evidence/06-2fa-enrolment.png)

**07. 2FA Login**

![2FA Login](evidence/07-2fa-login.png)

**08. Security Event Logging**

![Security Logs](evidence/08-security-logs.png)

### Wazuh SIEM Evidence

**09. Wazuh Rule 100110 – Failed Login Monitoring**

![Wazuh Rule 100110](evidence/09-wazuh-rule-100110-failed-login.png)

**10. Wazuh Rule 100111 – Account Lockout Detection**

![Wazuh Rule 100111](evidence/10-wazuh-rule-100111-account-lockout.png)

**11. Wazuh Brute-Force Detection – T1110**

![Wazuh Brute Force Detection](evidence/11-wazuh-brute-force-detection-t1110.png)

**12. MITRE ATT&CK T1110 Mapping**

![MITRE ATT&CK Mapping](evidence/12-mitre-attack-t1110-mapping.png)

**13. Wazuh Custom Detection Rules**

![Wazuh Custom Rules](evidence/13-wazuh-custom-detection-rules.png)

**14. Wazuh Live Alert Evidence**

![Wazuh Live Alert](evidence/14-wazuh-live-alert-evidence.png)

**15. Final SOC Integration Overview**

![SOC Integration Overview](evidence/15-final-wazuh-soc-integration-overview.png)

---

## 🛠️ Technologies and Tools

| Category | Technologies |
|---|---|
| Programming | Python |
| Database | SQLite |
| Password security | Scrypt |
| Authentication | TOTP, 2FA |
| Operating systems | Kali Linux, Ubuntu Server |
| SIEM | Wazuh |
| Log monitoring | Wazuh Agent, Wazuh Manager |
| Detection engineering | Custom Wazuh XML rules |
| Threat framework | MITRE ATT&CK |
| Version control | Git, GitHub |

---

## 🚀 Installation and Usage

### Prerequisites

- Python 3
- Git
- Linux environment or compatible operating system
- pip

### 1. Clone the Repository

```bash
git clone https://github.com/Naveen04050722/secure-python-app.git
```

### 2. Navigate to the Project

```bash
cd secure-python-app
```

### 3. Create a Virtual Environment

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Register a User

```bash
python -m app.cli register alice alice@example.com
```

### 6. Login

```bash
python -m app.cli login alice
```

### 7. Enable Two-Factor Authentication

```bash
python -m app.cli enable-2fa alice
```

Follow the application prompts to complete TOTP enrollment.

**Security note:** Keep TOTP enrollment secrets and QR codes private.

### 8. Run the Rate-Limit Demonstration

```bash
python test_rate_limit.py
```

This script uses a separate test database and demonstrates the configured rate limit.

---

## 📁 Project Structure

```text
secure-python-app/
│
├── app/
│   ├── __init__.py
│   ├── auth.py
│   ├── cli.py
│   ├── logging_utils.py
│   └── totp.py
│
├── tests/
│
├── evidence/
│   ├── 01-unit-tests.png
│   ├── 02-password-hashing.png
│   ├── 03-failed-login.png
│   ├── 04-account-lockout.png
│   ├── 05-rate-limit.png
│   ├── 06-2fa-enrolment.png
│   ├── 07-2fa-login.png
│   ├── 08-security-logs.png
│   ├── 09-wazuh-rule-100110-failed-login.png
│   ├── 10-wazuh-rule-100111-account-lockout.png
│   ├── 11-wazuh-brute-force-detection-t1110.png
│   ├── 12-mitre-attack-t1110-mapping.png
│   ├── 13-wazuh-custom-detection-rules.png
│   ├── 14-wazuh-live-alert-evidence.png
│   └── 15-final-wazuh-soc-integration-overview.png
│
├── .gitignore
├── README.md
├── requirements.txt
└── test_rate_limit.py
```

---

## ⚠️ Known Limitations

This project is an educational security lab and is not intended for production deployment.

Current limitations include:

- Rate limiting is in-memory and resets when the application process restarts.
- Rate limiting is not shared across multiple application processes.
- TOTP replay protection is not fully implemented.
- The application does not currently include password reset or account deletion functionality.
- The application uses a command-line interface rather than a web interface.
- The Wazuh detection rules are custom lab rules and require further tuning for production environments.
- Rule 100113 aggregates matching events without confirming that they originate from the same username.

### Future Improvements

- Implement persistent and distributed rate limiting.
- Add TOTP replay protection.
- Implement password reset and account recovery.
- Develop a secure web interface.
- Add automated security testing to CI/CD.
- Improve Wazuh detection logic with username-aware correlation.
- Add additional MITRE ATT&CK detection mappings.
- Implement centralized security monitoring dashboards.

---

## 🎯 Learning Outcomes

This project demonstrates practical experience with:

- Secure authentication system development.
- Password hashing and credential protection.
- Multi-factor authentication.
- Brute-force prevention mechanisms.
- Application security testing.
- Python security event logging.
- SIEM integration and log analysis.
- Custom Wazuh detection rule development.
- MITRE ATT&CK mapping.
- Security monitoring and detection engineering.

**Purple Team approach:** Build secure applications, simulate authentication attacks in a controlled lab, and develop detections to identify suspicious activity.

---

## 👨‍💻 Author

**Naveen Nallabothula**

Aspiring Cybersecurity Analyst | SOC Analyst L1 | Junior Penetration Tester

**Areas of Interest**
- Security Operations Center (SOC)
- SIEM and Security Monitoring
- Vulnerability Assessment and Penetration Testing
- Application Security
- Incident Detection and Response
- Threat Detection Engineering
- Blue Team and Red Team Operations

### Connect

- GitHub: https://github.com/Naveen04050722
- Portfolio: https://naveen04050722.github.io/sample/
- LinkedIn: https://www.linkedin.com/in/naveen-nallabothula-94ba11247/

---

## 📄 Disclaimer

This project was developed for educational purposes and authorized cybersecurity lab testing.

All attack simulations and security tests were conducted in controlled environments. Do not use these techniques against systems without explicit authorization.
