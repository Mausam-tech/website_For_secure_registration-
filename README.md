# Secure User Registration and Authentication System
**Business School of Nepal** — Cybersecurity Systems Design Assignment

## Overview

A secure web-based authentication prototype built using PHP, MySQL, HTML5, CSS3, and JavaScript . The application implements password hashing (bcrypt), Google reCAPTCHA v3, email OTP multi-factor authentication, role-based access control, and OWASP Top Ten mitigations.

All configurations (reCAPTCHA keys, email settings) are pre-configured and ready to run.

## Requirements

- XAMPP 8.0+ (Apache + MySQL + PHP 8.1+)
- Any modern browser (Chrome, Firefox, Edge)
- Internet connection (required for reCAPTCHA and email OTP)

## Setup

**1. Place the project folder:**
```
C:\xampp\htdocs\secure_register\
```

**2. Import the database:**
- Start Apache and MySQL in XAMPP Control Panel
- Open `http://localhost/phpmyadmin`
- Create a database named `secure_auth`
- Import `sql/schema.sql`

**3. Run the application:**
```
http://localhost/secure_register
```

## Implemented Features

### Basic
| Feature | Details |
|---------|---------|
| Registration & Login | With form validation and show/hide password |
| Password Strength | Live strength metre, score out of 100, real-time checklist |
| CAPTCHA | Google reCAPTCHA v3 — invisible, behavioural scoring |
| Multi-Factor Authentication | Email OTP — 6-digit code, 10-minute expiry, single use |
| Password Hashing | bcrypt, cost factor 12 |
| Password Policy | Min 8 chars, 90-day expiry, no reuse of last 5 passwords |
| Account Lockout | 15 minutes after 3 failed login attempts |
| Session Timeout | Auto-logout after 30 minutes of inactivity |

### Moderate
| Feature | Details |
|---------|---------|
| Role-Based Access Control | User and Admin roles with protected routes |
| Admin Panel | Enable/disable/delete users, force password reset, change roles |
| OWASP Top Ten | XSS, SQL injection, CSRF, broken access control, logging |
| Logging & Monitoring | Full audit log — every event recorded with IP and timestamp |

### Advanced
| Feature | Details |
|---------|---------|
| Nginx + UFW | Virtual host config in `nginx/secureauth.local.conf` |
| Self-Signed HTTPS | OpenSSL certificate setup documented below |
| Local Domain Hosting | `secureauth.local` via hosts file |

## Admin Panel

Access at: `http://localhost/secure_register/
use: 
 username: admin 
password: Admin@1234
Allows viewing all registered users, enabling/disabling accounts, deleting users, unlocking locked accounts, forcing password resets, changing roles, and viewing the full paginated audit log.

## Forgot Password

Available on the login page. Verifies the email is registered, sends a 6-digit OTP, and allows the user to set a new password after OTP verification. Password history and strength policy are enforced on reset.

## Advanced Setup (Linux / WSL2 only)

**Self-signed SSL certificate:**
```bash
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/ssl/secureauth/secureauth.key \
  -out /etc/ssl/secureauth/secureauth.crt \
  -subj "/C=NP/O=BSN/CN=secureauth.local"
```

**Local domain — add to hosts file:**
```
127.0.0.1  secureauth.local
```

**UFW firewall:**
```bash
sudo ufw enable
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
```

## Project Structure

```
secure_register/
├── index.php               Entry point
├── login.php               Login with reCAPTCHA v3
├── register.php            Registration with email OTP
├── dashboard.php           User dashboard
├── admin.php               Admin panel
├── forgot_password.php     Password reset via email OTP
├── change_password.php     In-app password change
├── logout.php              Session logout
├── php/
│   ├── config.php          Configuration (DB, reCAPTCHA, constants)
│   ├── auth.php            Authentication logic
│   ├── password_utils.php  Hashing, strength, history
│   ├── recaptcha.php       reCAPTCHA v3 verification
│   ├── otp.php             OTP generation and verification
│   ├── mailer.php          Gmail SMTP
│   ├── security.php        CSRF, XSS, security headers
│   ├── audit.php           Audit logging
│   └── db.php              Database connection
├── css/style.css
├── js/app.js
├── api/                    AJAX endpoints
├── sql/schema.sql          Database schema
├── nginx/                  Nginx virtual host config
└── .htaccess               Apache security rules
```

*PHP 8.x · MySQL · HTML5 · CSS3 · JavaScript · XAMPP*