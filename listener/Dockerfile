# Callback listener for the billing SDK honeypot (hp-shelld + hpctl).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssl iptables util-linux >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /nonexistent --shell /usr/sbin/nologin hpshell
COPY hp-shelld.py /opt/hp-shell/hp-shelld.py
COPY commands.sh /opt/hp-shell/commands.sh
COPY hpctl /usr/local/sbin/hpctl
COPY scanfilter.sh /usr/local/sbin/scanfilter.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /usr/local/sbin/hpctl /usr/local/sbin/scanfilter.sh
ENV PYTHONUNBUFFERED=1
VOLUME ["/etc/hp-shell", "/var/log/hp-shell", "/link"]
ENTRYPOINT ["/entrypoint.sh"]
