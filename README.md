# Security-Log-Analyzer
A Python-based security log analysis system with threat detection and Streamlit dashboard.

## About the Project
This project is a simple tool for analyzing Linux authentication logs.
The user can upload a log file, and the program analyzes it and displays the results in an organized dashboard.

## Features
- Upload log files.
- Extract IP addresses and usernames.
- Identify successful and failed login attempts.
- Display log events in tables and charts.
- Detect repeated failed login attempts.
- Show suspicious activity alerts.

## Technologies Used
- Python
- Streamlit
- Pandas
- Regular Expressions

## How to Run

Install the required libraries:
pip install -r requirements.txt


Run the application:
streamlit run app.py
