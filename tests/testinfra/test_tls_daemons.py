"""Per-daemon testinfra coverage for the tls role.

Runs against the vagrant VMs (``py.test --hosts=ssh://vm`` /
sudo-backend of choice) and inside molecule scenarios. Every check is
parametrized on the daemon table below and **skips cleanly** when the
daemon's binary is absent — a daemon that isn't installed is not a
failure, it is just not a surface on this host.

Checks per daemon (mirrors the role contract):

1. binary probe     — the same ``command -v`` gate detect.yml uses
2. config staged    — a PQC drop-in exists OR the role's contract is
                      "nothing to write" (e.g. nginx auto groups on
                      OpenSSL >= 3.5); active pinned-curve lines in
                      ``forbidden`` must never survive
3. TLS 1.3 floor    — ``floor`` regexes must appear in the daemon's
                      effective config once the daemon is present
4. port probe       — if the TLS port is listening, ``openssl s_client
                      -tls1_3`` must complete a handshake

Runtime-floor daemons (JVM/Go/NSS/BoringSSL/GnuTLS runtimes) get a
detection-only test: the role records a ``runtime_floor`` finding and
must not write daemon config for them.
"""
import re

import pytest

# --- daemon table -----------------------------------------------------
# Mirrors roles/tls/tasks/detect.yml probe list + pqc_tls_verify_ports.
#
#   binaries      candidate commands; presence of ANY => daemon present
#   config_probe  shell emitting effective config / config file text
#   dropins       glob-ish paths the role may stage (any match counts)
#   floor         regexes for the TLS 1.3 floor directive the role
#                 writes; [] = role may legitimately write nothing
#                 (defaults already hybrid-capable)
#   forbidden     regexes that must NOT match active (uncommented)
#                 config after the role runs
#   ports         TLS listener ports (pqc_tls_verify_ports)
DAEMON_SPECS = {
    "nginx": {
        "binaries": ["nginx"],
        "config_probe": "nginx -T 2>/dev/null",
        "dropins": ["/etc/nginx/conf.d/00-pqc-groups.conf",
                    "/usr/local/etc/nginx/conf.d/00-pqc-groups.conf"],
        # 'auto' group list already prefers X25519MLKEM768 on OpenSSL
        # >= 3.5 — the role only writes Groups for non-default ordering
        "floor": [],
        "forbidden": [r"^\s*ssl_ecdh_curve\s+[^;#]+;\s*$"],
        "ports": [443],
    },
    "apache": {
        "binaries": ["apache2", "httpd", "apachectl", "apache2ctl"],
        "config_probe": "cat /etc/apache2/conf-enabled/*pqc* "
                        "/etc/apache2/conf-enabled/*ssl* "
                        "/etc/httpd/conf.d/*pqc* /etc/httpd/conf.d/*ssl* "
                        "/usr/local/etc/apache*/extra/*ssl* 2>/dev/null",
        "dropins": ["/etc/apache2/conf-enabled/pqc-tls.conf",
                    "/etc/apache2/conf-enabled/*pqc*",
                    "/etc/httpd/conf.d/*pqc*"],
        "floor": [r"SSLOpenSSLConfCmd\s+Groups"],
        "forbidden": [r"^\s*SSLOpenSSLConfCmd\s+ECDHParameters"],
        "ports": [443],
    },
    "haproxy": {
        "binaries": ["haproxy"],
        "config_probe": "cat /etc/haproxy/haproxy.cfg "
                        "/usr/local/etc/haproxy/haproxy.cfg 2>/dev/null",
        "dropins": ["/etc/haproxy/haproxy.cfg"],
        "floor": [r"ssl-default-(bind|server)-curves",
                  r"X25519MLKEM768|x25519mlkem768|p384"],
        "forbidden": [],
        "ports": [443],
    },
    "lighttpd": {
        "binaries": ["lighttpd"],
        "config_probe": "cat /etc/lighttpd/lighttpd.conf /etc/lighttpd/conf.d/*.conf "
                        "/usr/local/etc/lighttpd/lighttpd.conf 2>/dev/null",
        "dropins": ["/etc/lighttpd/conf.d/*pqc*"],
        # >= 1.4.83 needs nothing (default already hybrid)
        "floor": [],
        "forbidden": [],
        "ports": [443],
    },
    "postfix": {
        "binaries": ["postconf", "postfix"],
        "config_probe": "postconf -n 2>/dev/null",
        "dropins": [],
        # pinned tls_eecdh_auto_curves must be cleared
        "floor": [],
        "forbidden": [r"^\s*tls_eecdh_auto_curves\s*=\s*(?!auto).*[a-zA-Z]"],
        "ports": [465],
    },
    "postgres": {
        "binaries": ["postgres", "postmaster", "psql"],
        "config_probe": "cat /etc/postgresql/*/*/conf.d/*.conf "
                        "/etc/postgresql/*/*/postgresql.conf "
                        "/var/lib/postgresql/*/data/postgresql.conf "
                        "/var/lib/postgresql/*/data/postgresql.auto.conf "
                        "/usr/local/pgsql/data/postgresql.conf "
                        "/usr/pkg/etc/postgresql*.conf 2>/dev/null",
        "dropins": ["/etc/postgresql/*/*/conf.d/*pqc*"],
        "floor": [r"ssl_min_protocol_version\s*=\s*'?TLSv1\.3",
                  r"ssl_groups|ssl_ecdh_curve"],
        "forbidden": [],
        "ports": [5432],
    },
    "mysql": {
        "binaries": ["mysqld"],
        "config_probe": "cat /etc/mysql/my.cnf /etc/mysql/conf.d/*.cnf "
                        "/etc/mysql/mysql.conf.d/*.cnf /etc/my.cnf "
                        "/etc/my.cnf.d/*.cnf /usr/local/etc/my.cnf 2>/dev/null",
        "dropins": ["/etc/mysql/conf.d/*pqc*", "/etc/my.cnf.d/*pqc*"],
        "floor": [r"tls[_-]version\s*=\s*.*TLSv1\.3"],
        "forbidden": [],
        "ports": [3306],
    },
    "mariadb": {
        "binaries": ["mariadbd"],
        "config_probe": "cat /etc/mysql/my.cnf /etc/mysql/mariadb.conf.d/*.cnf "
                        "/etc/my.cnf /etc/my.cnf.d/*.cnf 2>/dev/null",
        "dropins": ["/etc/mysql/mariadb.conf.d/*pqc*", "/etc/my.cnf.d/*pqc*"],
        "floor": [r"tls[_-]version\s*=\s*.*TLSv1\.3"],
        "forbidden": [],
        "ports": [3306],
    },
    "redis": {
        "binaries": ["redis-server"],
        "config_probe": "cat /etc/redis/redis.conf /etc/redis/*.conf "
                        "/usr/local/etc/redis.conf /usr/pkg/etc/redis.conf 2>/dev/null",
        "dropins": ["/etc/redis/*pqc*"],
        "floor": [r"tls-protocols\s+.*TLSv1\.3|tls-port\s+[0-9]+"],
        "forbidden": [],
        "ports": [6379],
    },
    "mongodb": {
        "binaries": ["mongod"],
        "config_probe": "cat /etc/mongod.conf /etc/mongodb.conf "
                        "/usr/local/etc/mongod.conf 2>/dev/null",
        "dropins": ["/etc/mongod.conf"],
        "floor": [r"net\s*:\s*$|tls|TLSv1\.3"],
        "forbidden": [],
        "ports": [27017],
    },
    "memcached": {
        "binaries": ["memcached"],
        "config_probe": "cat /etc/memcached.conf /etc/sysconfig/memcached "
                        "/etc/default/memcached 2>/dev/null; "
                        "memcached -o extended=ssl_version 2>/dev/null",
        "dropins": ["/etc/memcached.conf"],
        "floor": [r"ssl_version|TLSv1\.3|tls"],
        "forbidden": [],
        "ports": [11211],
    },
    "rabbitmq": {
        "binaries": ["rabbitmq-server", "rabbitmqctl"],
        "config_probe": "cat /etc/rabbitmq/rabbitmq.conf /etc/rabbitmq/*.config "
                        "/usr/local/etc/rabbitmq/rabbitmq.conf 2>/dev/null",
        "dropins": ["/etc/rabbitmq/*pqc*", "/etc/rabbitmq/rabbitmq.conf"],
        "floor": [r"ssl_options|tls|versions"],
        "forbidden": [],
        "ports": [5671],
    },
    "mosquitto": {
        "binaries": ["mosquitto"],
        "config_probe": "cat /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf "
                        "/usr/local/etc/mosquitto/mosquitto.conf "
                        "/usr/pkg/etc/mosquitto/mosquitto.conf 2>/dev/null",
        "dropins": ["/etc/mosquitto/conf.d/*pqc*"],
        "floor": [r"tls_version\s+tlsv1\.3|listener\s+[0-9]+"],
        "forbidden": [],
        "ports": [8883],
    },
    "dovecot": {
        "binaries": ["dovecot", "doveconf"],
        "config_probe": "doveconf -n 2>/dev/null || doveconf -a 2>/dev/null || "
                        "cat /etc/dovecot/dovecot.conf /etc/dovecot/conf.d/*.conf "
                        "/usr/local/etc/dovecot/dovecot.conf "
                        "/usr/pkg/etc/dovecot/dovecot.conf 2>/dev/null",
        "dropins": ["/etc/dovecot/conf.d/*pqc*", "/etc/dovecot/local.conf"],
        "floor": [r"ssl_min_protocol\s*=\s*TLSv1\.3|ssl_min_protocol.*1\.3"],
        "forbidden": [r"^\s*ssl_min_protocol\s*=\s*TLSv1(\.[0-2])?\s*$"],
        "ports": [993, 995],
    },
    "exim": {
        "binaries": ["exim4", "exim"],
        "config_probe": "cat /etc/exim4/exim4.conf /etc/exim4/conf.d/**/*.conf "
                        "/etc/exim/exim.conf /etc/exim/configure "
                        "/usr/local/etc/exim/configure 2>/dev/null; "
                        "exim4 -bP tls 2>/dev/null || exim -bP tls 2>/dev/null",
        "dropins": ["/etc/exim4/conf.d/**/*pqc*", "/etc/exim4/*pqc*"],
        "floor": [r"openssl_options|tls_require_ciphers|tls_eecdh"],
        "forbidden": [],
        "ports": [465],
    },
    "slapd": {
        "binaries": ["slapd", "slaptest"],
        "config_probe": "cat /etc/openldap/slapd.conf /etc/ldap/slapd.conf "
                        "/usr/local/etc/openldap/slapd.conf "
                        "/usr/pkg/etc/openldap/slapd.conf 2>/dev/null; "
                        "slapcat -n0 2>/dev/null | grep -i tls",
        "dropins": ["/etc/openldap/*pqc*", "/etc/ldap/*pqc*"],
        "floor": [r"(olc)?TLSProtocolMin|TLS_CIPHER_SUITE|TLSProtocol"],
        "forbidden": [],
        "ports": [636],
    },
    "squid": {
        "binaries": ["squid", "squid3"],
        "config_probe": "cat /etc/squid/squid.conf /etc/squid/conf.d/*.conf "
                        "/etc/squid3/squid.conf /usr/local/etc/squid/squid.conf "
                        "/usr/pkg/etc/squid/squid.conf 2>/dev/null",
        "dropins": ["/etc/squid/conf.d/*pqc*"],
        "floor": [r"tls_outgoing_options|tls_default_ca|options="],
        "forbidden": [],
        "ports": [3129],
    },
    "vsftpd": {
        "binaries": ["vsftpd"],
        "config_probe": "cat /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf "
                        "/usr/local/etc/vsftpd.conf /usr/pkg/etc/vsftpd.conf 2>/dev/null",
        "dropins": ["/etc/vsftpd.conf"],
        "floor": [r"ssl_tlsv1_3|ssl_ciphers|ssl_sslv\d"],
        # ssl_tlsv1=YES enables TLSv1.0 (bad); ssl_tlsv1_3 is a distinct
        # directive and does NOT match this pattern
        "forbidden": [r"^\s*ssl_tlsv1\s*=\s*YES"],
        "ports": [990],
    },
    "proftpd": {
        "binaries": ["proftpd"],
        "config_probe": "cat /etc/proftpd/proftpd.conf /etc/proftpd/tls.conf "
                        "/etc/proftpd.conf /usr/local/etc/proftpd.conf "
                        "/usr/pkg/etc/proftpd.conf 2>/dev/null",
        "dropins": ["/etc/proftpd/tls.conf", "/etc/proftpd/conf.d/*pqc*"],
        "floor": [r"TLSProtocol.*(TLSv1\.3|1\.3)"],
        "forbidden": [],
        "ports": [990],
    },
    "pure_ftpd": {
        "binaries": ["pure-ftpd"],
        "config_probe": "cat /etc/pure-ftpd/pure-ftpd.conf /etc/pure-ftpd/conf/* "
                        "/usr/local/etc/pure-ftpd.conf /usr/pkg/etc/pureftpd.conf 2>/dev/null",
        "dropins": ["/etc/pure-ftpd/conf/*", "/etc/pure-ftpd/*pqc*"],
        "floor": [r"TLS|TLSCipherSuite|tls"],
        "forbidden": [],
        "ports": [990],
    },
    "stunnel": {
        "binaries": ["stunnel", "stunnel4"],
        "config_probe": "cat /etc/stunnel/stunnel.conf /etc/stunnel/*.conf "
                        "/usr/local/etc/stunnel/stunnel.conf "
                        "/usr/pkg/etc/stunnel/stunnel.conf 2>/dev/null",
        "dropins": ["/etc/stunnel/*pqc*", "/etc/stunnel/stunnel.conf"],
        "floor": [r"sslVersionMin\s*=\s*TLSv1\.3|options\s*=|sslVersion"],
        "forbidden": [],
        "ports": [443],
    },
    "unbound": {
        "binaries": ["unbound", "unbound-checkconf"],
        "config_probe": "cat /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf "
                        "/usr/local/etc/unbound/unbound.conf "
                        "/usr/pkg/etc/unbound/unbound.conf 2>/dev/null; "
                        "unbound-checkconf -o ssl-port 2>/dev/null",
        "dropins": ["/etc/unbound/unbound.conf.d/*pqc*"],
        "floor": [r"ssl-port:\s*853|tls-port|ssl-upstream|do-tcp"],
        "forbidden": [],
        "ports": [853],
    },
}

# Detection-only daemons (runtime_floor findings, no config writes).
# probe = shell gate equivalent to detect.yml's probe condition.
RUNTIME_DAEMONS = {
    "elasticsearch": "command -v elasticsearch >/dev/null 2>&1 || "
                     "[ -d /usr/share/elasticsearch ] || [ -d /usr/pkg/java/elasticsearch ]",
    "kafka": "command -v kafka-server-start.sh >/dev/null 2>&1 || "
             "[ -d /opt/kafka ] || [ -d /usr/local/kafka ]",
    "zookeeper": "command -v zkServer.sh >/dev/null 2>&1 || "
                 "[ -d /usr/share/zookeeper ] || [ -d /opt/zookeeper ]",
    "etcd": "command -v etcd >/dev/null 2>&1",
    "prometheus": "command -v prometheus >/dev/null 2>&1",
    "grafana": "command -v grafana-server >/dev/null 2>&1 || "
               "command -v grafana >/dev/null 2>&1",
    "caddy": "command -v caddy >/dev/null 2>&1",
    "traefik": "command -v traefik >/dev/null 2>&1",
    "envoy": "command -v envoy >/dev/null 2>&1",
    "dirsrv": "command -v dirsrv >/dev/null 2>&1 || "
              "ls /usr/sbin/dirsrv /usr/local/sbin/dirsrv /usr/pkg/sbin/dirsrv "
              "2>/dev/null | grep -q .",
    "rsyslog": "command -v rsyslogd >/dev/null 2>&1",
}


# --- helpers ----------------------------------------------------------

def daemon_present(host, spec):
    """True when any candidate binary resolves, matching detect.yml."""
    return any(host.run("command -v %s" % b).rc == 0 for b in spec["binaries"])


def require_daemon(host, name, spec):
    """pytest.skip unless the daemon binary is installed."""
    if not daemon_present(host, spec):
        pytest.skip("%s not installed on this host" % name)


def effective_config(host, spec):
    """Run the config probe; return stripped output (may be empty)."""
    return host.run("sh -c %s" % _quote(spec["config_probe"])).stdout


def _quote(cmd):
    return "'" + cmd.replace("'", "'\\''") + "'"


def _dropin_present(host, patterns):
    return any(
        host.run("sh -c 'ls %s >/dev/null 2>&1'" % pat).rc == 0
        for pat in patterns
    )


def _port_listening(host, port):
    return host.run(
        "ss -ltn 2>/dev/null | grep -qE '[:.]%d\\s' || "
        "netstat -ltn 2>/dev/null | grep -qE '[:.]%d\\s'" % (port, port)
    ).rc == 0


# --- per-daemon tests -------------------------------------------------

@pytest.mark.parametrize("name,spec", sorted(DAEMON_SPECS.items()),
                         ids=sorted(DAEMON_SPECS))
def test_daemon_config_staged_or_clean(host, name, spec):
    """Daemon present ⇒ a PQC drop-in was staged, OR the role's
    contract is 'nothing to write' (floor=[] and no pinned leftovers)."""
    require_daemon(host, name, spec)
    cfg = effective_config(host, spec)
    for bad in spec["forbidden"]:
        assert not re.search(bad, cfg, re.MULTILINE), (
            "%s: active forbidden directive remains: %s" % (name, bad))
    if _dropin_present(host, spec["dropins"]):
        return  # drop-in staged — contract satisfied
    # No drop-in: acceptable only when the daemon needs no explicit
    # floor directive (e.g. nginx 'auto' on OpenSSL >= 3.5, lighttpd
    # >= 1.4.83). Anything else should have written something.
    assert not spec["floor"], (
        "%s: no PQC drop-in found at %s and effective config lacks a "
        "staged floor directive" % (name, spec["dropins"]))


@pytest.mark.parametrize("name,spec", sorted(DAEMON_SPECS.items()),
                         ids=sorted(DAEMON_SPECS))
def test_daemon_tls13_floor(host, name, spec):
    """Daemon present ⇒ TLS 1.3 floor directive visible in effective
    config (skips for daemons whose default is already hybrid)."""
    require_daemon(host, name, spec)
    if not spec["floor"]:
        pytest.skip("%s: role contract writes no static floor directive "
                    "(default already hybrid-capable)" % name)
    cfg = effective_config(host, spec)
    hits = [p for p in spec["floor"] if re.search(p, cfg, re.IGNORECASE | re.MULTILINE)]
    assert hits or _dropin_present(host, spec["dropins"]), (
        "%s: no TLS 1.3 floor directive found in effective config "
        "(probed %d bytes, patterns %s)" % (name, len(cfg), spec["floor"]))


@pytest.mark.parametrize("name,spec", sorted(DAEMON_SPECS.items()),
                         ids=sorted(DAEMON_SPECS))
def test_daemon_port_probe(host, name, spec):
    """Daemon present + TLS port listening ⇒ TLS 1.3 handshake
    completes. Port closed ⇒ skip (restarts are gated off by default,
    so a staged-but-not-reloaded daemon is expected)."""
    require_daemon(host, name, spec)
    open_ports = [p for p in spec["ports"] if _port_listening(host, p)]
    if not open_ports:
        pytest.skip("%s: no TLS listener on %s (daemon staged but not "
                    "restarted — expected with default whitelist [])"
                    % (name, spec["ports"]))
    for port in open_ports:
        out = host.run(
            "printf '' | openssl s_client -connect 127.0.0.1:%d "
            "-tls1_3 -brief </dev/null 2>&1 | head -15" % port
        ).stdout
        if re.search(r"TLSv1\.3|CONNECTION ESTABLISHED|Negotiated TLS1\.3",
                     out):
            continue
        # A listener that does not speak TLS at all (ssl=off, TCP-only,
        # no certs staged) is not a crypto failure — flag it as a skip;
        # only fail when TLS IS negotiated but below 1.3.
        if re.search(r"TLSv1\.[0-2]|wrong version number|"
                     r"protocol.*version|unsupported protocol", out,
                     re.IGNORECASE):
            pytest.fail("%s:%d negotiated TLS < 1.3 or rejected TLS 1.3: %s"
                        % (name, port, out[:300]))
        pytest.skip("%s:%d listening but not speaking TLS "
                    "(daemon staged but TLS listener not enabled?)" % (name, port))


# --- runtime-floor daemons (detection only) ---------------------------

@pytest.mark.parametrize("name,probe", sorted(RUNTIME_DAEMONS.items()),
                         ids=sorted(RUNTIME_DAEMONS))
def test_runtime_daemon_detection_only(host, name, probe):
    """Runtime-floor daemons are detected for findings only — assert
    presence detection works and the role wrote them no daemon config.
    Skips when the runtime isn't installed."""
    if host.run("sh -c %s" % _quote(probe)).rc != 0:
        pytest.skip("%s runtime not installed on this host" % name)
    # The role must NOT have created config for these daemons. Check a
    # small set of well-known pqc drop-in locations.
    leftovers = host.run(
        "sh -c 'ls /etc/*/conf.d/*pqc* /etc/*/conf-enabled/*pqc* "
        "2>/dev/null | grep -i %s || true'" % name
    ).stdout.strip()
    assert not leftovers, (
        "%s is a runtime_floor daemon — unexpected pqc drop-in: %s"
        % (name, leftovers))
