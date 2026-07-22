# Security Policy — AEGIS AI

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 2.x     | ✅ Current (Active) |
| 1.x     | ❌ End of Life      |

## Reporting a Vulnerability

AEGIS AI is a cybersecurity research and education project. We take security seriously.

### How to Report

**DO NOT** open a public GitHub Issue to report security vulnerabilities. This could expose the vulnerability to malicious actors before a fix is available.

Instead, please follow **Responsible Disclosure**:

1. **Email:** Contact the maintainer directly via your GitHub profile or open a private security advisory on GitHub
2. **Include in your report:**
   - Description of the vulnerability
   - Step-by-step reproduction instructions
   - Affected version(s)
   - Potential security impact
   - (Optional) Suggested fix or patch
3. **Response time:** We will acknowledge your report within **72 hours** and provide a fix timeline within **7 days**
4. **Credit:** Security researchers who responsibly disclose vulnerabilities will be credited in the CHANGELOG and AUDIT_REPORT.md

### GitHub Private Security Advisory

You can also use GitHub's built-in security advisory system:
1. Go to the repository → **Security** tab → **Advisories**
2. Click **"New draft security advisory"**
3. Fill in the details and submit privately

---

## Known Research Limitations

This is a **cybersecurity research prototype** developed as a learning project. Please be aware:

- **AI Models:** Trained on synthetic data. False positive rates in real environments are expected to be higher than documented.
- **NLP Copilot:** Uses rule-based matching internally. Not a live transformer model despite documentation descriptions.
- **Not for Production:** Do not deploy this system as the sole security monitoring solution for a live production environment without additional hardening.
- **SOAR Actions:** The `BLOCK_C2_IP` SOAR playbook logs intent but does not configure real firewall rules. This is a simulation feature.

---

## Security Hardening Checklist (Before Production Deployment)

Before deploying in any real environment:

- [ ] Replace all `.env.example` placeholder values with cryptographically generated secrets
- [ ] Enable HTTPS / TLS (use a reverse proxy like Nginx or Caddy)
- [ ] Enable MFA for all user accounts before deployment
- [ ] Restrict `CORS_ALLOWED_ORIGINS` to your actual production domain
- [ ] Move forensics storage to a tamper-evident, append-only volume
- [ ] Enable PostgreSQL + Redis instead of the local SQLite/InMemory fallback
- [ ] Review and restrict `AGENT_AUTH_TOKEN` rotation policy
- [ ] Enable audit logging to a write-once SIEM or log aggregation system

---

*AEGIS AI — Research Prototype | Developed by Hardy20102004 as a cybersecurity engineering learning project*
