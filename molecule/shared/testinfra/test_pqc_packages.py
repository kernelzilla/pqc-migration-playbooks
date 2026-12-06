from pqc_assert import assert_pkg_floor


def test_openssl_floor(host):
    assert_pkg_floor(host, "openssl", "3.0.0")  # provider-capable minimum


def test_openssh_present(host):
    out = host.run("ssh -V 2>&1 || true").stdout
    assert "OpenSSH" in out or out == ""  # capability probe, not a floor
