 AdvancedWebScanner

AdvancedWebScanner is a Python-based web vulnerability scanner built with Flask.  
It detects SQL Injection (Error-based, Time-based Blind, Union-based), Reflected and DOM XSS, missing security headers, and insecure HTTP methods.  
It is multi-threaded, generates PDF reports for each scan, and keeps a SQLite-based scan history.  
Ideal for educational purposes and penetration testing labs.

---

## Features

- **SQL Injection Detection**  
  - Error-based, Time-based Blind, Union-based  
  - Supports GET and POST requests  
  - Detects potential SQL errors and delays in server responses  

- **XSS Detection**  
  - Reflected and DOM-based  
  - Advanced payloads including attributes (`onfocus`, `onmouseover`)  

- **Security Headers & HTTP Methods**  
  - Checks for missing headers: `X-Frame-Options`, `X-XSS-Protection`, `Content-Security-Policy`  
  - Checks for unsafe HTTP methods: PUT, DELETE, TRACE, OPTIONS  

- **Multi-threaded Scanning**  
  - Uses concurrent futures for faster scanning  

- **PDF Reports**  
  - Generates a PDF report with all scan results  
  - Includes classification of risk: Low, Medium, High  

- **Scan History**  
  - Saves all scans in SQLite database for future reference  

---

## Installation

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/AdvancedWebScanner.git
cd AdvancedWebScanner
Create a virtual environment

bash
python -m venv venv
source venv/bin/activate   # Linux/Mac
venv\Scripts\activate      # Windows
Install requirements

bash

pip install -r requirements.txt
Usage
Run the Flask app

bash

python app.py
Open in your browser

cpp

http://127.0.0.1:5000
Enter URL to scan

Select HTTP method (GET/POST)

Click Scan

View results and download PDF report

View scan history

Go to /history to see all previous scans

Project Structure
csharp

AdvancedWebScanner/
│
├─ app.py                  # Main Flask application
├─ templates/
│   ├─ index.html           # Main page
│   ├─ results.html         # Scan results page
│   └─ history.html         # Scan history page
├─ static/
│   └─ style.css            # CSS styles
├─ reports/                 # PDF reports
├─ db.sqlite3               # SQLite database
├─ requirements.txt         # Python dependencies
├─ .gitignore
└─ LICENSE
Requirements
Python 3.10+

Flask

requests

fpdf

sqlite3 (built-in)

Install all dependencies with:

bash
pip install -r requirements.txt
License
This project is licensed under the MIT License. See the LICENSE file for details.
Disclaimer
This tool is intended for educational purposes and authorized penetration testing only.
Do not use it on websites you do not own or have permission to test.
contact : mustafazamzamkazak@gmail.com
yaml
نسخ الكود
 لللل
