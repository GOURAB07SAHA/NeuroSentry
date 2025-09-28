# NeuroSentry: A Machine Learning-Based Intrusion Detection System

This project is a Python-based Intrusion Detection System (IDS) designed to detect and flag cyber threats in real-time by analyzing both system logs and live network traffic.

## Features

- **Log Analysis:** Parses system authentication logs (`auth.log`) to identify potential brute-force attacks.
- **Machine Learning:** Uses an Isolation Forest model from Scikit-learn for anomaly detection.
- **Packet Analysis:** Sniffs live network traffic using Scapy to detect SYN flood (DDoS) attacks.
- **Dashboard:** Features a real-time monitoring dashboard built with Streamlit to visualize security alerts.

## Tech Stack

- **Backend:** Python
- **Libraries:** Scikit-learn, Pandas, Scapy, Streamlit
- **Environment:** Linux (WSL), Virtual Environments
- **Testing:** hping3

## Getting Started

1. Clone the repository.
2. Create and activate a virtual environment.
3. Install dependencies:
   `pip install -r requirements.txt`

