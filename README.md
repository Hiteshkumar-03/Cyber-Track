
# CyberTrack – Splunk-Based Cybersecurity Incident Reporting and Management System

**Program:** B.Tech Computer Science and Engineering (Cybersecurity)  
**Institution:** Alliance University, Bangalore  

## Overview
CyberTrack is a web-based cybersecurity incident reporting and lifecycle management application built with **Python Flask** and **SQLite**, integrated with **Splunk Enterprise** for structured JSON log ingestion, SPL analysis, and dashboard visualization.

## Features
- Web portal for submitting cybersecurity incidents across 6 categories (`Phishing`, `Malware`, `Suspicious Login`, `Unauthorized Access`, `Data Breach`, `Network Attack`) and 4 severity levels (`Low`, `Medium`, `High`, `Critical`).
- Relational SQLite persistence (`incidents.db`) with status lifecycle tracking (`Pending`, `Investigating`, `Resolved`).
- Automatic newline-delimited JSON event logging (`logs/incident_events.json`) for Splunk Enterprise monitoring (`sourcetype=_json`).

## Quick Start
```bash
pip install -r requirements.txt
python app.py
