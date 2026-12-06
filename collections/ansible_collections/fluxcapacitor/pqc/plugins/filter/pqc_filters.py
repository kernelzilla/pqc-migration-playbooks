# -*- coding: utf-8 -*-
"""Jinja filters for fluxcapacitor.pqc — thin wrappers over
module_utils.pqc_common so roles can classify and normalize without
duplicating tables. Usage: `{{ alg | fluxcapacitor.pqc.classify_algorithm }}`.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.fluxcapacitor.pqc.plugins.module_utils.pqc_common import (
    version_at_least,
    classify_algorithm,
    merge_verify_result,
    harvest_domain_state,
)


def is_pqc_capable(name):
    """True if the algorithm is pqc_native or hybrid_capable."""
    return classify_algorithm(name) in ("pqc_native", "hybrid_capable")


class FilterModule(object):
    def filters(self):
        return {
            "classify_algorithm": classify_algorithm,
            "is_pqc_capable": is_pqc_capable,
            "version_at_least": version_at_least,
            "merge_verify_result": merge_verify_result,
            "harvest_domain_state": harvest_domain_state,
        }
