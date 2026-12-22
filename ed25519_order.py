#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Ed25519 points of small and mixed order: the names of `cvo_nucleo/ed25519_order.py` (0.33.0).

Written here in 0.21.0 and taken by omega-nucleo-comune 0.7.0; from 0.33.0 the code is the nucleo's, copied unmodified by
its `nucleo_sync.py` into `cvo_nucleo/` (version and sha256 of every file in `cvo_nucleo/NUCLEO_MANIFEST.json`, checked
by CI). This module keeps the import name the callers, the vectors' generator and the copies of this tree already use.
Rules (SPEC §5 step 5, §35): the key decodes as RFC 8032 5.1.3 says, is not of small order and lies in the subgroup of
order L; R decodes and is not of small order."""
try:
    from cvo_nucleo.ed25519_order import (L, NEUTRAL, add, d, decode, encode, is_neutral, key_problem, p,  # noqa: F401
                                          r_problem, scalar_mul, strict_problem)
except ImportError:   # inside a package that holds this tree (python3 -m opencore.<module>)
    from .cvo_nucleo.ed25519_order import (L, NEUTRAL, add, d, decode, encode, is_neutral, key_problem, p,  # noqa: F401
                                           r_problem, scalar_mul, strict_problem)
