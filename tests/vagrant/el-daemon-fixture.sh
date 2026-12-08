#!/bin/sh
# Guest fixture for EL8/EL9/EL10 integration VMs. Installs a broad,
# representative set of daemons that roles/tls/tasks/detect.yml probes,
# using distro/EPEL package defaults. Services with mutually-conflicting
# default ports are installed for configuration/detection coverage but
# not all started.
set -u
export LC_ALL=C

echo "==> guest: $(cat /etc/os-release | sed -n 's/^PRETTY_NAME=//p' | tr -d '\"')"

# EPEL carries several common daemons not present in BaseOS/AppStream.
# Core coverage must not depend on EPEL being reachable, so failures here
# are reported but not fatal.
if ! rpm -q epel-release >/dev/null 2>&1; then
    dnf install -y epel-release || echo "WARNING: epel-release unavailable; optional daemon coverage reduced"
fi

core_pkgs="nginx httpd haproxy postfix mariadb-server postgresql-server memcached dovecot vsftpd stunnel unbound squid"
optional_pkgs="redis openldap-servers lighttpd proftpd mosquitto"

echo "==> installing core daemon fixture packages"
# shellcheck disable=SC2086
dnf install -y $core_pkgs

missing=""
for pkg in $optional_pkgs; do
    if rpm -q "$pkg" >/dev/null 2>&1; then
        echo "already present: $pkg"
        continue
    fi
    echo "==> installing optional daemon fixture package: $pkg"
    dnf install -y "$pkg" || missing="$missing $pkg"
done
[ -z "$missing" ] || echo "WARNING: optional packages unavailable/failed:$missing"

# The platform TLS verification uses these stock RHEL paths. Provide a
# CNSA-1.0-floor self-signed fixture identity when the image lacks one.
if [ ! -s /etc/pki/tls/certs/localhost.crt ] || [ ! -s /etc/pki/tls/private/localhost.key ]; then
    echo "==> generating localhost TLS fixture certificate (RSA-3072/SHA-384)"
    install -d -m 0755 /etc/pki/tls/certs
    install -d -m 0750 /etc/pki/tls/private
    openssl req -x509 -newkey rsa:3072 -sha384 -nodes -days 365 \
        -subj "/CN=localhost/O=kernelzilla.pqc fixture" \
        -keyout /etc/pki/tls/private/localhost.key \
        -out /etc/pki/tls/certs/localhost.crt
    chmod 0644 /etc/pki/tls/certs/localhost.crt
    chmod 0600 /etc/pki/tls/private/localhost.key
fi

# Package defaults on EL do not enable TLS for nginx. Add a small fixture
# TLS listener so negotiated-group verification has a real daemon endpoint.
# This is deliberately separate from any Ansible-managed PQC drop-in.
if [ -d /etc/nginx/conf.d ] && [ ! -f /etc/nginx/conf.d/pqc-fixture-ssl.conf ]; then
    cat > /etc/nginx/conf.d/pqc-fixture-ssl.conf <<'NGINX'
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name localhost;

    ssl_certificate     /etc/pki/tls/certs/localhost.crt;
    ssl_certificate_key /etc/pki/tls/private/localhost.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    root /usr/share/nginx/html;
}
NGINX
fi

# Initialize PostgreSQL's stock data directory so postgresql.conf exists;
# the TLS role intentionally does not guess/create cluster state.
if command -v postgresql-setup >/dev/null 2>&1 && [ ! -f /var/lib/pgsql/data/postgresql.conf ]; then
    postgresql-setup --initdb || echo "WARNING: postgresql initdb failed"
fi

# Start non-conflicting fixture services. Web/proxy daemons that all want
# port 80/443 (httpd, haproxy, lighttpd) remain installed-but-stopped;
# nginx owns the fixture TLS endpoint. proftpd/vsftpd similarly conflict,
# so only vsftpd is started.
for unit in nginx mariadb postgresql redis memcached postfix vsftpd squid mosquitto; do
    if systemctl cat "$unit.service" >/dev/null 2>&1; then
        systemctl enable --now "$unit.service" 2>/dev/null || \
            echo "WARNING: $unit did not start (not fatal; detection coverage does not require it)"
    fi
done

nginx -t 2>&1 || true
printf '\n==> installed fixture package versions\n'
rpm -q nginx httpd haproxy postfix mariadb-server postgresql-server redis memcached dovecot vsftpd stunnel unbound squid openldap-servers lighttpd proftpd mosquitto 2>&1 || true
printf '\n==> fixture service states\n'
systemctl --no-pager --type=service --state=running 2>/dev/null | sed -n '1,35p' || true
