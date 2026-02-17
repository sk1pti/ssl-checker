# SSL Certificate Checker

Check SSL certificate expiration and details.

## Features

- 📅 Check certificate expiration
- 🔒 Show certificate details
- ⚠️ Alert before expiration
- 📋 Multiple hosts support
- 📊 JSON output

## Usage

```bash
# Check single host
ssl check example.com

# Check with port
ssl check example.com --port 8443

# Days until expiration warning
ssl check example.com --warn 30

# Show full certificate details
ssl check example.com --details

# Check multiple hosts
ssl check-list hosts.txt

# JSON output
ssl check example.com --json
```

## Install

```bash
pip install ssl-checker
```

## License

MIT
