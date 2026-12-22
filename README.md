# web-app-VAPT-writeups
Web Application VAPT assessment reports documenting OWASP Top 10 vulnerabilities, Proof of Concepts (PoCs), and remediation

**Assessor:** Rudranshika
**Target Environment:** PortSwigger Web Security Academy – Login Module (Authorized Lab)  
**Assessment Type:** Black-Box Web Application Penetration Test  
**Tools Used:** Kali Linux, Burp Suite Community Edition (Proxy & Repeater)  

---

## 1. Executive Summary
During a web application security assessment of the authentication module (`/login`), a **Critical** SQL Injection vulnerability was identified. User-supplied input in the `username` parameter is concatenated directly into a backend SQL query without proper sanitization or parameterization. This allows an unauthenticated attacker to manipulate the database query logic and gain full administrative access without knowing a valid password.

---

## 2. Vulnerability Summary

| ID | Vulnerability Name | OWASP Top 10 Category | Affected Endpoint | Severity | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | Authentication Bypass via SQL Injection (CWE-89) | A03:2021 – Injection | `POST /login` (`username` parameter) | **Critical** | Remediated in Lab |

---

## 3. Technical Finding: VULN-01 – SQL Injection Login Bypass

### Description
The login form accepts `username` and `password` parameters via an HTTP `POST` request. Because the application builds the SQL authentication query dynamically using raw string concatenation, injecting a single quote (`'`) breaks out of the data context into the SQL command context, and a SQL comment (`-- `) neutralizes the password verification check.

### Steps to Reproduce (Proof of Concept)
1. Navigated to the application login page (`/login`) using Burp Suite's built-in browser.
2. Submitted a standard login request with dummy credentials (`username=ram` & `password=password123`) and captured the `POST /login` request in **Burp Suite Proxy**.
3. Sent the request to **Burp Repeater** and modified the `username` parameter to inject a SQL comment payload:
   ```http
   POST /login HTTP/2
   Host: <lab-id>.web-security-academy.net
   Content-Type: application/x-www-form-urlencoded

   csrf=<valid_csrf_token>&username=administrator'--+&password=password123
   ```
4. **Observation:** The server executed `SELECT * FROM users WHERE username = 'administrator'-- ' AND password = 'password123'`, bypassing the password check and returning an **`HTTP/2 302 Found`** redirect with an authenticated `administrator` session.

### Business & Security Impact
* **Complete Account Takeover:** Attackers can log in as an administrator or any known user without credentials.
* **Data Breach:** Full administrative access exposes sensitive user records, personally identifiable information (PII), and internal configuration settings.

### Remediation (How to Fix)
1. **Primary Fix – Use Parameterized Queries (Prepared Statements):** Ensure user input is treated strictly as literal data rather than executable SQL commands:
   * *Vulnerable Code:* `cursor.execute("SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'")`
   * *Secure Code:* `cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))`
2. **Defense-in-Depth:** Implement strict server-side input validation (allowlisting expected username characters) and enforce the Principle of Least Privilege on the database account.
