import json
import glob
from pqc_assert import assert_report_schema


def test_report_schema(host):
    paths = glob.glob("/var/lib/pqc-reports/pqc-readiness-*.json") + \
            glob.glob("/tmp/pqc-verify-dryrun/pqc-readiness-*.json")
    for p in paths:
        content = host.file(p).content.decode()
        assert assert_report_schema(json.loads(content))
