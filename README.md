
# SENTINEL — File Integrity Monitor

![Python](https://img.shields.io/badge/Python-3-blue)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Version](https://img.shields.io/badge/Version-1.0.0-green)

## About the Project

SENTINEL is a file integrity monitoring tool that I built
using Python to explore how file tampering can be detected
using cryptographic hashing.

The idea is simple: store the original SHA-256 hashes of
trusted files and compare them whenever a change occurs.
If a file is modified, deleted or newly added, SENTINEL
detects the change and reports it.

I built this project to gain practical experience in
cybersecurity beyond theoretical concepts and understand
how file integrity monitoring works.

## Features

- SHA-256 file hashing
- Creation of a trusted file baseline
- Real-time file monitoring
- Detection of modified, deleted and newly added files
- Detection of changes made while monitoring was inactive
- Automatic integrity checks during startup
- Security event logging with timestamps
- Interactive terminal-based interface
- Detection of corrupted or invalid baselines
- Monitoring of nested directories

## Tools and Technologies

| Technology | Usage |
|---|---|
| Python | Application development |
| hashlib | SHA-256 hash generation |
| Watchdog | Real-time filesystem monitoring |
| Rich | Terminal interface and formatted output |
| JSON | Storing file fingerprints |
| Logging | Recording security events |
| pathlib | Managing files and directories |

## How It Works

1. SENTINEL scans the protected directory and generates
   a SHA-256 hash for each file.
2. These hashes are stored in a baseline JSON file.
3. During verification, current file hashes are compared
   with the original baseline.
4. Any detected changes are reported through the terminal.
5. During real-time monitoring, filesystem events are
   checked and recorded in the security log.

The baseline acts as a reference for identifying changes
to the original files.

## Project Structure

```text
SENTINEL/
├── protected/
│   └── config.txt
├── screenshots/
├── baseline.py
├── file_hash.py
├── hash_test.py
├── monitor.py
├── verify.py
├── security.py
├── sentinel.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Getting Started

Download or clone this repository and open the project
folder in VS Code.

Open the PowerShell terminal and follow these steps.

### 1. Create a virtual environment

```powershell
python -m venv .venv
```

### 2. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install the required libraries

```powershell
python -m pip install -r requirements.txt
```

### 4. Generate the baseline

Make sure the files inside the protected directory are
in a known-good state before generating the baseline.

```powershell
python baseline.py
```

### 5. Start SENTINEL

```powershell
python sentinel.py
```

## Using SENTINEL

The command centre provides four options:

| Option | Action |
|---|---|
| 1 | Run a manual integrity scan |
| 2 | Start real-time monitoring |
| 3 | View recent security logs |
| 4 | Exit the application |

Press Ctrl+C to stop real-time monitoring.

## Testing

During development, I tested SENTINEL under different
conditions to understand how it responds to file changes
and unexpected errors.

The tests included:

- Modifying an existing file
- Deleting a protected file
- Adding an unknown file
- Adding files inside nested directories
- Modifying files while monitoring was inactive
- Removing the baseline file
- Corrupting the baseline JSON
- Providing an invalid SHA-256 fingerprint
- Removing the protected directory
- Entering invalid menu options
- Restoring files to their original state

Testing corrupted baselines initially resulted in a Python
traceback. I later improved the error handling so the
verification and monitoring engines could reject invalid
baselines without crashing with a traceback.

## Project Screenshots

### SENTINEL Command Centre

![Command Centre](screenshots/10_command_centre.png)

### Real-Time File Tampering Detection

![Integrity Detection](screenshots/07_automated_integrity_detection.png)

### Offline Tampering Detection

![Offline Detection](screenshots/09_offline_tamper_detection.png)

### Security Event Logging

![Security Logging](screenshots/24_startup_violation_logging.png)

### Corrupted Baseline Detection

![Baseline Protection](screenshots/23_monitor_baseline_protection.png)

## What I Learned

Working on this project helped me understand:

- How cryptographic hashing works
- Why small file changes produce different SHA-256 hashes
- The importance of integrity in the CIA triad
- How file integrity monitoring systems detect changes
- How filesystem events can be monitored using Python
- How security events can be recorded and investigated
- Why input validation and exception handling matter
- How separate Python modules can work together

## Limitations

SENTINEL is a learning project and is not intended to
replace professional endpoint security software.

- It detects file changes but does not prevent them.
- Baseline files and security logs are not tamper-resistant.
- There is a small gap between the startup integrity scan
  and the beginning of real-time monitoring.
- Baseline validation does not guarantee its authenticity.
- Some validation logic is duplicated across modules.

## Future Improvements

Possible improvements for future versions include:

- Authenticated baseline storage
- Tamper-resistant security logs
- Improved filesystem event coverage
- Centralized security alerts

## Disclaimer

This project is intended for educational purposes and
authorized monitoring of local files.

