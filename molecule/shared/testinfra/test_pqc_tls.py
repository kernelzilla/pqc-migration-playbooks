from pqc_assert import assert_tls_group


def test_tls_endpoint(host):
    eps = host.ansible.get_variables().get("pqc_verify_tls_endpoints") or []
    if not eps:
        return  # no listener deployed by this scenario
    for ep in eps:
        h, _, p = ep.partition(":")
        cls, _ = assert_tls_group(host=host.backend.host if hasattr(host.backend, "host") else host,
                                  port=int(p or 443), expected="hybrid")
        assert cls == "hybrid"
