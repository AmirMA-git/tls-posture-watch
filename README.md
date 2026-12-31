# tls-posture-watch

<p align="left">
  <a href="https://github.com/AmirMA-git/tls-posture-watch/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/tls-posture-watch/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Category-Defensive_TLS_%26_Headers-2FA37C?style=flat-square" alt="TLS Posture" />
  <img src="https://img.shields.io/badge/Export-JSON_%7C_Prometheus-4E8CC9?style=flat-square" alt="Prometheus" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Zero-dependency defensive TLS certificate expiration, protocol version, and HTTP security header monitor (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) for owned production web services.**

---

## Quick Start

```bash
git clone https://github.com/AmirMA-git/tls-posture-watch.git
cd tls-posture-watch

# Verify certificate expiry & security headers on your own production domains
python3 tls_watch.py --host am-alimadadi.com --warn-days 21

# Run unit tests
python3 -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
