USB Mitra — USB Forensic Monitoring System 
Overview

USB Mitra is a Windows-based real-time USB monitoring and forensic analysis tool developed in Python. It continuously tracks USB device connections and disconnections, extracts hardware metadata, and evaluates device behavior using a heuristic-based risk scoring engine.

The system is designed for endpoint security, digital forensics, and detection of suspicious USB activity in real-world environments.
Key Features 

Real-Time USB Monitoring Detects USB insertions and removals instantly Uses Windows WMI event system (Win32_PnPEntity) Background thread-based monitoring for continuous tracking Device Intelligence System

USB Mitra automatically analyzes connected devices and extracts:

VID / PID (Vendor & Product ID) Device manufacturer/vendor details Device classification: Mass Storage Devices HID (Keyboard/Mouse) Audio Devices Network Adapters

Built-in vendor recognition supports common manufacturers like Logitech, Microsoft, Dell, HP, etc.

Risk Scoring Engine

Each USB device is evaluated using a heuristic scoring system (0–100):

Risk factors include:

Unknown or untrusted vendor Suspicious HID behavior patterns Anomalous device naming patterns Known exploit-like device signatures

Risk Levels:

🟢 Low Risk (Safe devices) 
🟠 Medium Risk (Unverified devices) 
🔴 High Risk (Potentially malicious) 
Forensic Logging System Logs all USB events into CSV format Stores: Timestamp Device name Vendor details Event type (connect/disconnect) Risk score Supports audit report generation for analysis 
GUI Dashboard

Built using Tkinter (ttk styled interface):

Live event monitoring table Searchable USB activity logs Color-coded risk indicators Real-time statistics: Total connections Disconnections Threat alerts 🔐 Whitelist System Trusted devices can be whitelisted Prevents repeated alerts for known safe USB devices Reduces false positives

Alert System
USB Mitra provides system-level alerts:

Beep notification on device connection High-risk device detection warnings  System Architecture

USB Device Event (WMI Listener Thread) → Device Metadata Extraction → VID/PID Parsing & Vendor Identification → Risk Scoring Engine → Event Logging (CSV) → GUI Dashboard Update → Alert Trigger (if required)

Tech Stack 
Python 
Tkinter (GUI framework) 
WMI (Windows Management Instrumentation) 
Threading (real-time processing) 
CSV Logging 
Windows System APIs 
Installation & Run

Install dependencies pip install pywin32
Run the project python usb_mitra.py 
Example Output Time Device Vendor Risk Level Score 12:10 USB Drive SanDisk Low 20 12:15 Unknown HID Unknown High 85 
Use Cases Endpoint security monitoring USB intrusion detection systems Digital forensic investigations Corporate device control systems Detection of malicious USB devices (Rubber Ducky-style attacks) 
Future Improvements SQLite / PostgreSQL integration Machine learning-based anomaly detection Encrypted forensic logs Network-wide USB monitoring (enterprise version) Linux support via udev rules Cloud-based dashboard 
Disclaimer
This project is intended strictly for educational and defensive cybersecurity purposes only. It should only be used on authorized systems.
