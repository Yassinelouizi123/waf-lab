# WAF Lab

Compares ModSecurity (OWASP CRS) with a small custom rule-based Python WAF, both in front of DVWA. Joint project.

**Status:** work in progress. This is a rebuilt version. The rules have unit tests; the full Docker comparison has not been re-run yet.

```bash
docker compose up
```

- Custom WAF: http://127.0.0.1:8001
- ModSecurity: http://127.0.0.1:8002

```bash
python -m unittest
```

DVWA is deliberately vulnerable. Keep it on your own machine.
