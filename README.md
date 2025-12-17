# Site Integrity Check (Bash)

Lightweight, stack-agnostic filesystem integrity checker for Linux web servers.

This project scans all sites under `/var/www/html` and sends email alerts **only when suspicious activity is detected**, avoiding noise from normal development or deployments.

---

## Features

- Detects PHP files added to WordPress uploads
- Detects hidden PHP files
- Detects randomly named PHP files
- Monitors critical entry points:
  - WordPress: `index.php`
  - Laravel: `public/index.php`
  - Generic PHP: `index.php`
- Flags common malware patterns:
  - eval, base64_decode, gzinflate
  - php://input, shell_exec, proc_open
- Snapshot-based comparison (no historical growth)
- Cron-friendly and production-safe

---

## Requirements

- Linux (Ubuntu / Debian recommended)
- Bash
- find, grep, sha256sum
- Outbound SMTP access

---

## Email Delivery (SendGrid + msmtp)

This project uses `msmtp` as a lightweight SMTP relay.

### Install dependencies

```bash
apt update
apt install -y msmtp msmtp-mta mailutils
```

### Configure msmtp

Create `/etc/msmtprc`:

```ini
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
logfile        /var/log/msmtp.log
auto_from      off
maildomain     example.com

account sendgrid
host smtp.sendgrid.net
port 587
from alert@example.com
user apikey
password SG_YOUR_SENDGRID_API_KEY

account default : sendgrid
```

Set permissions:

```bash
chmod 600 /etc/msmtprc
touch /var/log/msmtp.log
chmod 600 /var/log/msmtp.log
```

### SendGrid setup

1. Create an API Key with **Mail Send: Full Access**
2. Verify a sender identity (Single Sender or Domain Authentication)
3. Replace placeholders in `/etc/msmtprc`

### Test email delivery

```bash
echo "SMTP test" | mail -r alert@example.com -s "Test" you@example.com
```

---

## Script Installation

1. Copy `site-integrity-check.sh` to `/usr/local/bin`
2. Make it executable:

```bash
chmod +x /usr/local/bin/site-integrity-check.sh
```

3. First run initializes the baseline:

```bash
/usr/local/bin/site-integrity-check.sh
```

Snapshots are stored in `/var/lib/site-integrity`.

---

## Cron Setup

Example: run daily at 03:30

```bash
crontab -e
```

```bash
30 3 * * * /usr/local/bin/site-integrity-check.sh
```

Test cron-style execution:

```bash
env -i PATH=/usr/bin:/bin /usr/local/bin/site-integrity-check.sh
```

---

## Configuration Options

Inside the script:

- `EMAIL_TO` — alert destination
- `DEPLOY_WINDOW_START / END` — allowed change window
- `TRUSTED_OWNERS_REGEX` — users allowed to modify files
- Exclusion paths in `site_inventory`

---

## Security Notes

- No inbound ports opened
- No daemons running
- No sensitive data stored
- Suitable for public repositories

---

## License

MIT
