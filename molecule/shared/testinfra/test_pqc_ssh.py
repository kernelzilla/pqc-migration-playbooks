from pqc_assert import assert_ssh_kex


def test_ssh_kex(host):
    cls, non_nist, _ = assert_ssh_kex(host, port=22)
    assert cls in ("hybrid", "pq-ready", "unmeasured")
