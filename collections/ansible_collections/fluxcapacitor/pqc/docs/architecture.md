# Architecture — fluxcapacitor.pqc

## Pipeline

```
preflight ──► inventory ──► policy ──► tls ──► ssh ──► vpn ──► pki ──► verify ──► contain+report
 (assert)     (detect)    (platform    (hybrid   (staged    (IKE   (CA +   (assert  (document,
 facts,       surfaces,   crypto       KEX,      rollout,   PQ KE) trust   real     segment,
 support      findings)   policy,      P-384     serial 1)          rot.)  algs)    monitor)
 matrix)                 OpenSSL                          floors)
```

Policy precedes domains because crypto-policies (RHEL/SLES) and
OpenSSL defaults precondition every downstream listener. SSH is a
separate play with `serial: 1` — the staged second-sshd + validation
mechanics live in the `ssh` role; the orchestrator only constrains
batch size and ordering (TLS first so TLS rollback paths exist before
SSH can strand anyone).

## Role map

| role | writes | reads | key facts |
|---|---|---|---|
| inventory | `/var/lib/pqc-inventory` | — | `pqc_inventory_report`, findings |
| platform_* | crypto-policy/OpenSSL defaults | inventory findings | `pqc_platform_facts` |
| tls | service TLS config | policy facts, inventory | negotiated group assertions |
| ssh | sshd staged config | inventory | serial-1 rollout, rollback handler |
| vpn | swanctl/libreswan/racoon-disable | inventory | `addke1=ml_kem_768` |
| pki | CA issue/reissue/trust | inventory certs | composite whitelist gated |
| verify | `pqc_verify_report_dir` | all `pqc_verify_results` | classification vocab |
| contain | exception records, rules, timer | findings list | `pqc_verify_results.contain` |

Every domain registers `pqc_verify_results.<domain>`; the
consolidated report harvests both registration interfaces
(`pqc_verify_results` primary, `pqc_<domain>_*` facts secondary) —
`not_present` when neither exists.
