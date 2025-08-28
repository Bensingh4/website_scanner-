# app.py

import socket
from datetime import datetime
from urllib.parse import urlparse
import ssl
import requests
from flask import Flask, render_template, request

# --- Constants ---
SECURITY_HEADERS = {
    'Content-Security-Policy': 'The best defense against Cross-Site Scripting (XSS) attacks.',
    'X-Content-Type-Options': 'Prevents the browser from guessing content types, which can lead to security risks.',
    'X-Frame-Options': 'Protects visitors against "clickjacking" attacks where a site is loaded in a hidden frame.',
    'Strict-Transport-Security': 'Forces the browser to only communicate with the server over a secure HTTPS connection.'
}

# --- Flask App Initialization ---
app = Flask(__name__)

# --- Helper Functions ---

def check_security_headers(headers: dict) -> list[dict]:
    """Checks for the presence of important security headers."""
    results = []
    for header, description in SECURITY_HEADERS.items():
        if header in headers:
            results.append({'name': header, 'status': 'Detected', 'class': 'ok', 'description': description})
        else:
            results.append({'name': header, 'status': 'Missing', 'class': 'missing', 'description': description})
    return results

def check_ssl_certificate(hostname: str) -> dict:
    """Checks the SSL certificate for its expiry date."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_date_str = cert['notAfter']
                expiry_date = datetime.strptime(expiry_date_str, '%b %d %H:%M:%S %Y %Z')
                days_remaining = (expiry_date - datetime.now()).days

                if days_remaining < 0:
                    return {'status': f'Certificate has EXPIRED!', 'class': 'failed', 'score_impact': 2}
                elif days_remaining < 30:
                    return {'status': f'Expires in {days_remaining} days.', 'class': 'warning', 'score_impact': 1}
                else:
                    return {'status': f'Valid for {days_remaining} days.', 'class': 'ok', 'score_impact': 0}
    except socket.gaierror:
        return {'status': 'Hostname could not be resolved.', 'class': 'failed', 'score_impact': 2}
    except Exception as e:
        return {'status': f'Could not check SSL cert. Error: {e}', 'class': 'failed', 'score_impact': 2}

def calculate_risk_level(results: dict) -> dict:
    """Calculates a simple risk score based on scan results."""
    score = 0
    if results.get('error'):
        return {'level': 'Indeterminate', 'class': 'warning', 'description': 'Scan could not be completed.'}

    # Add points for missing headers
    missing_headers = sum(1 for h in results.get('header_results', []) if h['class'] == 'missing')
    score += missing_headers

    # Add points for SSL issues
    score += results.get('ssl_results', {}).get('score_impact', 2)

    if score == 0:
        return {'level': 'Low Risk', 'class': 'ok', 'description': 'This site has good foundational security settings.'}
    elif score <= 2:
        return {'level': 'Medium Risk', 'class': 'warning', 'description': 'This site is missing some recommended security settings.'}
    else:
        return {'level': 'High Risk', 'class': 'failed', 'description': 'This site has critical security issues that should be addressed.'}

def perform_scan(url: str) -> dict:
    """Orchestrates the entire scan process for a given URL."""
    scan_results = {}
    try:
        response = requests.get(url, timeout=10)
        scan_results['status_code'] = response.status_code
        hostname = urlparse(url).netloc
        
        scan_results['header_results'] = check_security_headers(response.headers)
        if url.startswith('https'):
            scan_results['ssl_results'] = check_ssl_certificate(hostname)
        else:
            scan_results['ssl_results'] = {'status': 'Site is not using HTTPS.', 'class': 'failed', 'score_impact': 2}
    except requests.exceptions.RequestException as e:
        scan_results['error'] = f"Could not connect to the URL. Error: {e}"
    
    # Calculate risk level after getting the results
    scan_results['risk_level'] = calculate_risk_level(scan_results)
    return scan_results

# --- Flask Routes ---

@app.route('/')
def home():
    """Renders the main homepage with the input form."""
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    """Handles the form submission and displays the results."""
    url = request.form['url']
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    results = perform_scan(url)
    return render_template('results.html', url=url, results=results)

# --- Main Execution Block ---
if __name__ == '__main__':
    app.run(debug=True)