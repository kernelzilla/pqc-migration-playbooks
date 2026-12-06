# fluxcapacitor.pqc — `verify` role

Read-only verification layer answering per host, with evidence:
**which crypto surfaces actually negotiate post-quantum algorithms
right now, and which still don't?** Assertions probe *negotiated*
algorithms (AGENTS.md rule 6), never config contents.

## Classification vocabulary (shared contract)

| Class | Meaning |
|---|---|
| `pq-ready` | pure/standards-track PQ negotiated (pure MLKEM group, mlkem768x25519 with no classical fallback required) |
| `hybrid` | RFC 10024 hybrid group or `mlkem768x25519-sha256` — the correct default; `sntrup761` also maps here with `non_nist: true` |
| `classical-only` | X25519/P-256/RSA-era only |
| `contained` | known-weak surface deliberately isolated/flagged (e.g. NetBSD racoon) |
| `unmeasured` | probe impossible — absent service, closed port, no creds, toolchain can't express the probe. **Never evidence of weak crypto** |

Overall = worst-severity present (`pq-ready` > `hybrid` > `contained`
> `classical-only` ranking; lowest wins). `unmeasured` is **excluded**
from the ordering and gates only via
`pqc_verify_fail_on_unmeasured`/`pqc_strict`.

## Variables

| Var | Default | Meaning |
|---|---|---|
| `pqc_verify_enabled` | true | role gate |
| `pqc_verify_tls_endpoints` | [] (auto-detect listeners) | `host:port` list; 587 uses `-starttls smtp` |
| `pqc_verify_tls_group` | "" (auto) | `X25519MLKEM768` native; `x25519_mlkem768` when only oqsprovider exists |
| `pqc_verify_ssh_target`/`_port`/`_connect_opts` | localhost:22 | dedicated probe opts (never logs keys) |
| `pqc_verify_use_testssl` | auto | merge testssl.sh >=3.2 KEM findings |
| `pqc_verify_use_nmap` | false | nmap `ssh2-enum-algos` corroboration |
| `pqc_verify_negative_tests` | false | non-disruption proofs (X25519-only client must succeed under hybrid, fail-or-warn under pure; pure leaking classical → `misconfig`) |
| `pqc_verify_fail_on_classical` | false | CI gate: fail on `classical-only`/`contained` vs warn |
| `pqc_verify_fail_on_unmeasured` | false | opt-in unmeasured gate |
| `pqc_verify_report_dir` | `{{ pqc_report_dir }}` = `/var/lib/pqc-reports` | host-side report dir (tmpdir under `pqc_dry_run`) |
| `pqc_controller_report_dir` | `reports/` | controller-side fleet merge dir |

## Soft contract

Consumes `pqc_platform_facts`/`pqc_surfaces[]` when a platform role ran
first (reusing `negotiated_check_cmd` hints), but works standalone on
unconverted hosts — it then *is* the inventory of how classical the
host still is. Never a hard dependency.

## Outputs

`pqc-readiness-<host>.json|.md` under the report dir;
`pqc_verify_results.verify` (summary, overall, gates, report paths) +
`pqc_verify_findings` per shared-context rule 12.

## Rollback

Read-only — nothing to roll back; reports may simply be deleted.

## License

Apache-2.0
