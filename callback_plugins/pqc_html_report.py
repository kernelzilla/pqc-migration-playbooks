# pqc_html_report.py — kernelzilla.pqc aggregate callback.
#
# Writes one self-contained HTML report per host to the configured
# directory (default /tmp) at the end of EVERY ansible-playbook run:
#   /tmp/pqc-report-<host>-<playbook>-<UTC %Y%m%dT%H%M%SZ>.html
#
# Enabled via `callbacks_enabled = pqc_html_report` in ansible.cfg
# (or ANSIBLE_CALLBACKS_ENABLED). Plugin discovery path:
# `callback_plugins = ./callback_plugins`.
#
# Data source: every task result that carries `ansible_facts`
# (set_fact / setup / gather_facts) is harvested for `pqc_*` facts and
# a curated set of OS facts — the same pqc_verify_results +
# pqc_<domain>_findings / pqc_<domain>_capable contract that site.yml
# merges into conversion JSON, so reports render for any playbook,
# not just the full pipeline.
#
# All render/write failures degrade to display.warning — a report bug
# must never break a playbook run.

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

DOCUMENTATION = """
    name: pqc_html_report
    type: aggregate
    short_description: Write a per-host self-contained HTML PQC report after each playbook run
    version_added: "2.0"
    description:
      - Renders kernelzilla.pqc conversion state (pqc_verify_results,
        pqc_<domain>_findings, pqc_<domain>_capable), run stats and host
        facts into one standalone HTML file per host.
      - No external assets; safe to open from /tmp on any workstation.
    options:
      directory:
        description: Directory the per-host HTML reports are written to.
        ini:
          - section: callback_pqc_html_report
            key: directory
        env:
          - name: PQC_HTML_REPORT_DIR
        default: /tmp
        type: path
"""

from ansible.plugins.callback import CallbackBase

try:
    from ansible import context
except Exception:  # pragma: no cover - context always exists on 2.x
    context = None

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
except ImportError:  # pragma: no cover - ansible requires jinja2
    Environment = None

# Domains in pipeline order; extra keys found in pqc_verify_results are appended.
DOMAIN_ORDER = ['preflight', 'inventory', 'policy', 'tls', 'ssh',
                'vpn', 'pki', 'verify', 'contain', 'report']

# Curated unprefixed keys harvested from setup/gather_facts ansible_facts.
OS_FACT_KEYS = (
    'distribution', 'distribution_version', 'distribution_release',
    'os_family', 'kernel', 'architecture', 'service_mgr',
    'virtualization_type', 'virtualization_role', 'fqdn', 'hostname',
    'nodename', 'selinux', 'python', 'default_ipv4', 'fips',
)

# Tooltip glossary: term -> short explanation. Rendered as CSS tooltips
# (data-tip) and as a footer glossary in the report.
GLOSSARY = {
    # algorithms & protocols
    'ML-KEM': 'FIPS 203 Module-Lattice Key Encapsulation (CRYSTALS-Kyber) — the NIST-standardized PQ key-establishment scheme.',
    'ML-DSA': 'FIPS 204 Module-Lattice Digital Signature (CRYSTALS-Dilithium) — NIST-standardized PQ signatures.',
    'SLH-DSA': 'FIPS 205 Stateless Hash-based Signatures (SPHINCS+) — conservative PQ signature backup.',
    'mlkem768x25519-sha256': 'Hybrid SSH key exchange: ML-KEM-768 + X25519. OpenSSH default since 10.0, available since 9.9 — the target KEX.',
    'sntrup761x25519-sha512': 'Hybrid SSH KEX: Streamlined NTRU Prime 761 + X25519 (OpenSSH >= 9.0) — PQ fallback tier for hosts without ML-KEM.',
    'ssh-mldsa44-ed25519': 'Composite OpenSSH host-key signature (ML-DSA-44 + Ed25519): both must be forged to impersonate. The only sanctioned Ed25519 use.',
    'X25519MLKEM768': 'RFC 10024 hybrid TLS 1.3 group: X25519 + ML-KEM-768 — the recommended default hybrid group.',
    'SecP384r1MLKEM1024': 'RFC 10024 hybrid TLS group: P-384 + ML-KEM-1024 — fully CNSA 2.0 aligned.',
    'X25519': 'Classical Curve25519 ECDH — retained inside hybrid groups; not sufficient alone.',
    'ecdh-sha2-nistp384': 'Classical ECDH over NIST P-384 — the CNSA 1.0 fallback floor when no PQ path exists. Never lower than P-384.',
    'ecdsa-sha2-nistp384': 'ECDSA over NIST P-384 — replacement for deprecated Ed25519 host/user keys.',
    'Ed25519': 'Edwards-curve signature — quantum-vulnerable (Shor). Deprecated: rotate to ecdsa-sha2-nistp384 (except composite ssh-mldsa44-ed25519).',
    'secp384r1': 'NIST P-384 elliptic curve — the classical 384-bit floor.',
    'oqsprovider': 'OpenSSL 3 provider from Open Quantum Safe exposing experimental PQ algorithms — opt-in via pqc_experimental.',
    'Rosenpass': 'Post-quantum key-exchange daemon that feeds rotating preshared keys into WireGuard.',
    'leancrypto': 'Minimal crypto library providing ML-KEM/ML-DSA backends for GnuTLS and others.',
    # standards & programs
    'FIPS 203': 'NIST standard for ML-KEM (key encapsulation), finalized August 2024.',
    'FIPS 204': 'NIST standard for ML-DSA (digital signatures), finalized August 2024.',
    'FIPS 205': 'NIST standard for SLH-DSA (stateless hash-based signatures), finalized August 2024.',
    'CNSA 2.0': 'NSA Commercial National Security Algorithm Suite 2.0 — PQ transition requirements for National Security Systems.',
    'CNSA 1.0': 'Pre-PQ NSA suite — the fallback floor here: P-384 ECDHE/ECDSA, AES-256-GCM, SHA-384, RSA-3072 minimum.',
    'NIST IR 8547': 'NIST transition report: quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035.',
    'RFC 10024': 'IETF hybrid key exchange groups for TLS 1.3 (e.g. X25519MLKEM768).',
    'RFC 9370': 'IKEv2 multiple key exchanges — PQ+classical hybrid for IPsec.',
    'RFC 8784': 'IKEv2 post-quantum preshared keys (PPK).',
    # concepts
    'hybrid': 'Hybrid profile: classical + PQ negotiated together (X25519MLKEM768, mlkem768x25519-sha256). Default bridging strategy — PQ protection now, classical safety net.',
    'pure': 'Pure PQC profile: no classical component — for environments that have completed transition.',
    'cnsa2': 'CNSA 2.0 profile: strict NSA-suite alignment (ML-KEM-1024-level parameters, P-384 floor where classical remains).',
    'cnsa2_ready': 'Host posture meets the CNSA 2.0 readiness gate computed by the verify role.',
    'apply': 'Real run — changes were applied.',
    'dry_run': 'Check-mode/detect run — no changes were made; this report reflects what would change.',
    'tier': 'SSH capability tier: mlkem (>=9.9), sntrup_only (9.0–9.8), or classical (<9.0).',
    'floor_met': 'Whether the negotiated/configured crypto meets the CNSA 1.0 floor (P-384, AES-256-GCM, SHA-384, RSA-3072+).',
    'nistQuantumSecurityLevel': 'NIST PQC security category 1–5 (roughly AES-128 through AES-256 equivalent resistance).',
    'kills_pqc': 'A configuration pin that blocks PQ negotiation (e.g. a forced classical-only curve/algorithm list).',
    'effective_kex': 'The key-exchange algorithm actually negotiated on a live connection.',
    'weak_256': 'Crypto at or below the 256-bit NIST curve / AES-128 level — below the 384-bit fallback floor.',
    'sub-floor': 'Ciphers below the CNSA 1.0 fallback floor: P-384 curves, AES-256-GCM, SHA-384, RSA-3072 minimum. These must be replaced or contained.',
    # finding fields & classifications
    'quantum_vulnerable': 'Breakable by a cryptographically relevant quantum computer (Shor) — must migrate.',
    'classical_only': 'Classical crypto only, no PQ path available on this component yet.',
    'pqc_capable': 'Component can negotiate post-quantum algorithms natively.',
    'hybrid_capable': 'Component supports hybrid (classical+PQ) negotiation.',
    'unknown': 'Could not be classified — needs manual review.',
    'detected': 'Component/finding was detected on the host.',
    'not_detected': 'Component was not detected on the host.',
    'applied': 'Phase ran and applied its changes (or its detect/report pass in dry-run).',
    'skipped': 'Phase intentionally skipped (disabled, gated, or capability absent).',
    'not_present': 'Phase produced no data — role absent, disabled, or playbook did not reach it.',
    'internet_facing': 'Reachable from a non-loopback address — higher harvest-now-decrypt-later exposure.',
    'long_lived': 'Data or keys whose confidentiality must outlive the quantum threat window.',
    'mission_critical': 'Service whose outage is unacceptable — change windows and rollback plans apply.',
    # capability booleans
    'openssh_mlkem': 'OpenSSH supports mlkem768x25519-sha256 (>=9.9).',
    'openssh_sntrup761': 'OpenSSH supports sntrup761x25519-sha512 (>=9.0).',
    'openssl_native_pqc': 'OpenSSL >=3.5 with native ML-KEM/ML-DSA/SLH-DSA providers.',
    'openssl_provider_capable': 'OpenSSL 3.x provider architecture — oqsprovider can be loaded.',
    'oqsprovider_present': 'oqsprovider is installed (experimental algorithms opt-in via pqc_experimental).',
    'fips_mode': 'FIPS mode enforced — constrains which algorithms may be offered.',
    'tls_pqc_capable': 'The TLS stack can negotiate a post-quantum group.',
    'segmentation_applied': 'Containment segmentation (network/service isolation) applied.',
    'racoon_contained': 'Legacy racoon IKE daemon contained (classical-only, no PQ path).',
    'anchor_distributed': 'PQ CA trust anchor distributed to trust stores.',
    'profile_applied': 'A TLS group profile was applied to daemon/client configuration.',
    'pins_removed': 'Classical-only curve/algorithm pins removed from daemon configs.',
    'negotiated': 'The group/KEX actually negotiated on a live probe.',
    'findings_count': 'Raw finding count before prioritization.',
    'critical_count': 'Findings classified critical (internet-facing, long-lived, or mission-critical matches).',
    'exceptions': 'Containment exceptions: crypto that cannot migrate — documented and monitored.',
    'conditional_exceptions': 'Exceptions that may clear once a dependency upgrades.',
    'violations': 'Exceptions whose conditions are not met — unresolved exposure.',
    'issued_count': 'Certificates issued by the PQ/hybrid CA this run.',
    'surfaces': 'Crypto surfaces the platform role touched or assessed.',
    'daemons': 'TLS-serving daemons detected and their linked TLS library.',
    'groups': 'TLS 1.3 groups configured/probed on this host.',
    'gates': 'Verify-role readiness gates and their pass/fail state.',
    'overall': 'Aggregate verify verdict for the host.',
    'evidence': 'Probe output or config line proving the finding.',
    # pipeline phases
    'preflight': 'Phase 0: support-matrix, var-type and privilege assertions before anything runs.',
    'inventory': 'Phase 1: read-only cryptographic inventory — where quantum-vulnerable crypto lives.',
    'policy': 'Phase 2: platform crypto layer (crypto-policies, OpenSSL/GnuTLS defaults, package baseline).',
    'tls': 'Phase 3: TLS 1.3 hybrid groups for daemons and clients (RFC 10024).',
    'ssh': 'Phase 4: staged OpenSSH PQ KEX migration — serial 1, canary-verified, rollback-guarded.',
    'vpn': 'Phase 5: IPsec/IKEv2 PQ key exchange (RFC 8784/9242/9370) and WireGuard+Rosenpass.',
    'pki': 'Phase 6: PQ/hybrid CA, certificate reissuance, trust anchors (private/test PKI only).',
    'verify': 'Phase 7: post-change assertions — negotiated algorithms verified live, not assumed.',
    'contain': 'Phase 8: containment of non-upgradable crypto — documented, segmented, monitored.',
    'report': 'Consolidated per-host conversion report (JSON + this HTML).',
}

_STATUS_BADGE = ('applied', 'skipped', 'not_present')

# Names that indicate crypto below the CNSA 1.0 fallback floor (384-bit
# NIST). curve25519/X25519 intentionally absent — policy retains it for
# hybrid KEX. ssh-mldsa44-ed25519 excluded via _SUB384_EXCLUDE.
_SUB384 = re.compile(
    r'nistp(192|224|256)|secp(160|192|224|256)r1|prime256v1|'
    r'ecdsa-sha2-nistp256|ecdh-sha2-nistp256|'
    r'ssh-rsa|ssh-dss|rsa-?(1024|2048)|'
    r'diffie-hellman-group(1|14)|group-exchange|'
    r'3des|rc4|arcfour|blowfish|cast128|md5|sha1(?![\w-])|aes-?(128|192)-gcm|aes-128|'
    r'ed25519', re.I)
_SUB384_EXCLUDE = ('mldsa44-ed25519', 'x25519mlkem', 'mlkem768x25519')
_CIPHER_KEYS = ('kex', 'hostkey_algo', 'keytype', 'algorithm', 'cipher',
                'group', 'sig_alg', 'sig_alg_evidence', 'server_sig',
                'component', 'name')
_LABEL_KEYS = ('kex', 'hostkey_algo', 'algorithm', 'cipher', 'group',
               'component', 'name', 'type')

# Domain -> (playbook, remediation blurb) for recommended actions.
# 'inventory' and 'verify' are read-only phases -> no apply command.
_DOMAIN_ACTION = {
    'package': ('platform', 'Replace or remove sub-floor crypto packages and raise the platform baseline.'),
    'policy':  ('platform', 'Raise the platform crypto floor (crypto-policies, OpenSSL/GnuTLS baseline, package updates).'),
    'tls':     ('tls', 'Enable TLS 1.3 hybrid groups on daemons/clients and remove sub-floor algorithm pins.'),
    'ssh':     ('ssh', 'Stage OpenSSH post-quantum KEX and rotate sub-floor host keys (canary-verified, rollback-guarded).'),
    'vpn':     ('vpn', 'Enable IKEv2 hybrid/PPK key exchange or WireGuard+Rosenpass on VPN paths.'),
    'pki':     ('pki', 'Stand up the PQ/hybrid CA, reissue certificates, distribute trust anchors.'),
    'contain': ('contain', 'Contain crypto that cannot migrate — segment, document, monitor.'),
}

# Severity: everything in this section is below the CNSA 1.0 floor (2);
# role-classified quantum_vulnerable findings escalate to 3.
_SEV_LABEL = {3: 'quantum vulnerable', 2: 'below floor'}
_SEV_CLASS = {3: 'quantum_vulnerable', 2: 'sub-floor'}


def _safe_name(s: str) -> str:
    return re.sub(r'[^A-Za-z0-9._-]', '_', str(s)) or 'unknown'


def _host_name(result) -> str:
    host = getattr(result, 'host', None)
    if host is None:
        return 'unknown'
    return getattr(host, 'name', None) or host.get_name()


class CallbackModule(CallbackBase):
    """Per-host self-contained HTML report at end of each playbook run."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = 'aggregate'
    CALLBACK_NAME = 'pqc_html_report'
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._hosts = {}            # name -> {'pqc': {}, 'sys': {}}
        self._failures = []         # [{'host','task','msg'}]
        self._playbook = 'adhoc'
        # gather_facts/setup are implicit tasks — opt in so OS facts land.
        self.wants_implicit_tasks = True

    # -- data harvest ---------------------------------------------------

    def _state(self, host):
        return self._hosts.setdefault(host, {'pqc': {}, 'sys': {}})

    def _harvest(self, result):
        facts = result.result.get('ansible_facts') if isinstance(result.result, dict) else None
        if not isinstance(facts, dict):
            return
        st = self._state(_host_name(result))
        for k, v in facts.items():
            if k.startswith('pqc_'):
                st['pqc'][k] = v
                continue
            # setup/gather_facts keys are ansible_-prefixed; strip it so
            # either spelling lands under the template's clean names.
            base = k[len('ansible_'):] if k.startswith('ansible_') else k
            if base in OS_FACT_KEYS:
                st['sys'][base] = v

    # -- callback hooks ---------------------------------------------------

    def v2_playbook_on_start(self, playbook):
        fname = getattr(playbook, '_file_name', None) or 'adhoc'
        self._playbook = os.path.splitext(os.path.basename(fname))[0] or 'adhoc'

    def v2_runner_on_ok(self, result):
        self._harvest(result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._harvest(result)
        res = result.result if isinstance(result.result, dict) else {}
        msg = res.get('msg') or res.get('stderr') or res.get('module_stderr') or 'task failed'
        self._failures.append({
            'host': _host_name(result),
            'task': result.task_name,
            'msg': str(msg)[:2000],
            'ignore_errors': bool(ignore_errors),
        })

    def v2_runner_item_on_ok(self, result):
        self._harvest(result)

    def v2_runner_item_on_failed(self, result):
        self._harvest(result)

    # -- report assembly ---------------------------------------------------

    def _opt(self, key, default=None):
        try:
            return self.get_option(key)
        except Exception:
            return default

    def _mode(self, facts):
        mode = (facts.get('pqc_verify_results') or {}).get('preflight', {}).get('mode')
        if mode in ('apply', 'dry_run'):
            return mode
        cli_check = False
        try:
            cli_check = bool(context.CLIARGS.get('check', False)) if context else False
        except Exception:
            pass
        if cli_check or facts.get('pqc_dry_run_eff') or facts.get('pqc_dry_run'):
            return 'dry_run'
        return 'apply'

    def _domains(self, facts):
        vr = facts.get('pqc_verify_results') or {}
        if not isinstance(vr, dict):
            vr = {}
        names = list(DOMAIN_ORDER) + sorted(set(vr) - set(DOMAIN_ORDER))
        out = []
        for name in names:
            blk = dict(vr.get(name) or {})
            findings = blk.get('findings')
            if findings is None:
                findings = facts.get('pqc_%s_findings' % name) or []
            capable = blk.get('capable')
            if capable is None:
                capable = facts.get('pqc_%s_capable' % name)
            extras = {k: v for k, v in blk.items()
                      if k not in ('status', 'findings', 'capable')}
            out.append({
                'name': name,
                'status': blk.get('status', 'applied' if name in vr else 'not_present'),
                'capable': capable,
                'findings': findings if isinstance(findings, list) else [findings],
                'extras': extras,
            })
        return out

    def _weak(self, domains):
        """Findings at/below 256-bit classical — under the P-384 fallback
        floor — plus anything the roles flagged quantum_vulnerable."""
        out = []
        for d in domains:
            for f in d['findings']:
                if not isinstance(f, dict):
                    continue
                # not_detected = probed and absent; unmeasured = gate with no
                # service present to measure. Neither is detected weak crypto.
                if f.get('status') == 'not_detected' \
                        or f.get('classification') == 'unmeasured':
                    continue
                cipherish = ' '.join(str(f.get(k) or '') for k in _CIPHER_KEYS)
                named = bool(_SUB384.search(cipherish)) and not any(
                    x in cipherish for x in _SUB384_EXCLUDE)
                if not (f.get('weak_256') or f.get('floor_met') is False
                        or f.get('classification') == 'quantum_vulnerable'
                        or named):
                    continue
                svc = (f.get('service') or f.get('surface') or f.get('daemon')
                       or f.get('component') or f.get('file') or f.get('name')
                       or f.get('user') or '')
                detail = (f.get('detail') or f.get('rationale') or f.get('remediation')
                          or f.get('recommended_action') or f.get('reason')
                          or f.get('evidence') or '')
                fdom = f.get('domain')
                out.append({'domain': d['name'],
                            'fdomain': fdom if isinstance(fdom, str) and fdom else d['name'],
                            'service': str(svc),
                            'detail': str(detail), 'finding': f})
        return out

    @staticmethod
    def _severity(f):
        if f.get('classification') == 'quantum_vulnerable':
            return 3
        return 2

    def _summary(self, pqc, domains, weak, failures, host, mode):
        """Executive summary: verdict, deduplicated risk groups, and
        recommended actions so the operator knows where they stand."""
        groups = {}
        for w in weak:
            f = w['finding']
            # label by the field that actually matched the floor scan, so
            # e.g. a finding flagged for ssh-ed25519 doesn't display its
            # (unrelated, hybrid) kex value.
            label = next(
                (str(f[k]) for k in _LABEL_KEYS
                 if f.get(k) and _SUB384.search(str(f[k]))
                 and not any(x in str(f[k]) for x in _SUB384_EXCLUDE)),
                None) or next(
                (str(f[k]) for k in _LABEL_KEYS if f.get(k)), 'weak crypto')
            key = (w['fdomain'], w['service'], label, w['detail'])
            g = groups.get(key)
            if g is None:
                g = groups[key] = {
                    'domain': w['domain'], 'fdomain': w['fdomain'],
                    'service': w['service'], 'label': label,
                    'detail': w['detail'], 'count': 0, 'severity': 0,
                    'flags': f.get('flags') if isinstance(f.get('flags'), dict) else {},
                }
            g['count'] += 1
            g['severity'] = max(g['severity'], self._severity(f))
        grouped = sorted(groups.values(),
                         key=lambda g: (-g['severity'], g['fdomain'],
                                        g['service'], g['label']))
        for g in grouped:
            g['sev_label'] = _SEV_LABEL[g['severity']]
            g['sev_class'] = _SEV_CLASS[g['severity']]

        weak_total = sum(g['count'] for g in grouped)
        services = sorted({g['service'] for g in grouped if g['service']})
        qv = sum(1 for g in grouped if g['severity'] == 3)

        # recommended actions, in pipeline order, targeting the domain the
        # finding actually belongs to (not the card it was reported under)
        weak_domains = []
        for g in grouped:
            if g['fdomain'] not in weak_domains:
                weak_domains.append(g['fdomain'])
        _ord = {'package': 'policy'}  # package findings remediate at phase 2
        ordered_doms = sorted(
            weak_domains,
            key=lambda x: DOMAIN_ORDER.index(_ord.get(x, x))
            if _ord.get(x, x) in DOMAIN_ORDER else 99)
        actions = []
        if failures:
            actions.append({
                'kind': 'warn',
                'text': 'Resolve %d failed task%s first — see Task failures below.'
                        % (len(failures), 's' if len(failures) != 1 else ''),
            })
        for dom in ordered_doms:
            pb, desc = _DOMAIN_ACTION.get(dom, (None, None))
            if pb:
                actions.append({
                    'kind': 'act', 'text': '%s: %s' % (dom, desc),
                    'command': 'scripts/run-playbooks.sh %s --apply -l %s' % (pb, host),
                })
            elif dom in ('inventory', 'verify'):
                actions.append({
                    'kind': 'info',
                    'text': '%s findings are read-only detections — act on the '
                            'owning service playbooks.' % dom,
                })
        if not grouped:
            if pqc.get('pqc_cnsa2_ready'):
                actions.append({'kind': 'ok',
                                'text': 'No sub-floor cryptography detected and the '
                                        'CNSA 2.0 readiness gate is met.'})
            else:
                actions.append({'kind': 'info',
                                'text': 'No sub-floor cryptography detected on this run.'})

        # verdict sentences
        readiness = {
            True: 'Host meets the CNSA 2.0 readiness gate.',
            False: 'Host is not yet quantum-ready (CNSA 2.0 gate unmet).',
        }.get(pqc.get('pqc_cnsa2_ready'),
              'Quantum-readiness was not assessed on this run.')
        if grouped:
            risk = ('%d distinct sub-floor cipher%s (%d finding%s) across %d service%s.'
                    % (len(grouped), 's' if len(grouped) != 1 else '',
                       weak_total, 's' if weak_total != 1 else '',
                       len(services), 's' if len(services) != 1 else ''))
        else:
            risk = 'No cryptography below the CNSA 1.0 fallback floor was detected.'
        headline = [
            'Detection run — no changes were applied.' if mode == 'dry_run'
            else 'Apply run — changes were made this run.',
            readiness, risk,
        ]
        level = ('critical' if qv or failures
                 else 'warn' if grouped else 'ok')
        return {'level': level, 'headline': headline, 'groups': grouped,
                'services': services, 'qv_count': qv, 'weak_total': weak_total,
                'weak_distinct': len(grouped), 'actions': actions}

    def _ctx(self, host, stats, now):
        st = self._hosts.get(host, {'pqc': {}, 'sys': {}})
        pqc = st['pqc']
        domains = self._domains(pqc)
        host_failures = [f for f in self._failures if f['host'] == host]
        weak = self._weak(domains)
        mode = self._mode(pqc)
        payload = {
            'schema': 'kernelzilla.pqc/html-report/1',
            'generator': 'kernelzilla.pqc pqc_html_report callback',
            'host': host,
            'generated': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
            'playbook': self._playbook,
            'mode': mode,
            'profile': pqc.get('pqc_profile'),
            'cnsa2_ready': pqc.get('pqc_cnsa2_ready'),
            'strict': pqc.get('pqc_strict'),
            'system': st['sys'],
            'stats': stats.summarize(host),
            'domains': domains,
            'weak': weak,
            'summary': self._summary(pqc, domains, weak, host_failures, host, mode),
            'roles_available': pqc.get('pqc_roles_available') or {},
            'failures': host_failures,
        }
        return dict(payload, glossary=GLOSSARY, payload=payload)

    def _render(self, ctx):
        tpl_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates')
        env = Environment(loader=FileSystemLoader(tpl_dir),
                          autoescape=select_autoescape(
                              enabled_extensions=('j2', 'html', 'htm', 'xml'),
                              default_for_string=True, default=True))
        env.filters['tojson'] = lambda v, **kw: json.dumps(v, default=str, **kw)
        return env.get_template('pqc_report.html.j2').render(**ctx)

    def _unique_path(self, directory, host, ts):
        base = os.path.join(directory, 'pqc-report-%s-%s-%s' % (
            _safe_name(host), _safe_name(self._playbook), ts))
        path, n = base + '.html', 2
        while os.path.exists(path):
            path = '%s-%d.html' % (base, n)
            n += 1
        return path

    def v2_playbook_on_stats(self, stats):
        if Environment is None:
            self._display.warning('pqc_html_report: jinja2 unavailable — report skipped')
            return
        directory = self._opt('directory', '/tmp') or '/tmp'
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as ex:
            self._display.warning('pqc_html_report: cannot create %s: %s' % (directory, ex))
            return
        ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        now = datetime.now(timezone.utc)
        for host in sorted(stats.processed.keys()):
            try:
                html = self._render(self._ctx(host, stats, now))
                path = self._unique_path(directory, host, ts)
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(html)
                self._display.display('pqc_html_report: wrote %s' % path)
            except Exception as ex:  # never break a run over reporting
                self._display.warning('pqc_html_report: failed for %s: %s' % (host, ex))
