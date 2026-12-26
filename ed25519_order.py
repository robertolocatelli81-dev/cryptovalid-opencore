#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Ed25519 points of small and mixed order: the names of `cvo_nucleo/ed25519_order.py` (0.33.0).

Written here in 0.21.0 and taken by omega-nucleo-comune 0.7.0; from 0.33.0 the code is the nucleo's, copied unmodified by
its `nucleo_sync.py` into `cvo_nucleo/` (version and sha256 of every file in `cvo_nucleo/NUCLEO_MANIFEST.json`, checked
by CI). This module keeps the import name the callers, the vectors' generator and the copies of this tree already use;
from 0.33.1 its key_problem and strict_problem keep the core's answer for each key of 32 octets (KEYS_KEPT).
Rules (SPEC §5 step 5, §35): the key decodes as RFC 8032 5.1.3 says, is not of small order and lies in the subgroup of
order L; R decodes and is not of small order."""
try:
    from cvo_nucleo import ed25519_order as _core
except ImportError:   # inside a package that holds this tree (python3 -m opencore.<module>)
    from .cvo_nucleo import ed25519_order as _core
L, NEUTRAL, add, d, decode, encode, is_neutral, p = (_core.L, _core.NEUTRAL, _core.add, _core.d, _core.decode, _core.encode,
                                                      _core.is_neutral, _core.p)
r_problem, scalar_mul = _core.r_problem, _core.scalar_mul

# 0.33.1: the answer of the core's key_problem for each 32-octet key, kept for the process (a pure function of the octets).
# The callers check the same trusted key once for every signature of an input: without it each check is a scalar
# multiplication by L (about 1.6 ms, Python 3.11), against about 0.13 ms for the signature itself, and a file of many
# signatures under one key took that time for each (measured on 2026-12-25). Emptied when it reaches KEYS_KEPT.
KEYS_KEPT = 4096
_KEYS: dict = {}


def key_problem(pub):
    """the core's key_problem; a key of 32 octets is computed once"""
    if isinstance(pub, (bytes, bytearray)) and len(pub) == 32:
        k = bytes(pub)
        try:
            return _KEYS[k]
        except KeyError:
            why = _core.key_problem(k)
            if len(_KEYS) >= KEYS_KEPT:
                _KEYS.clear()
            _KEYS[k] = why
            return why
    return _core.key_problem(pub)


def strict_problem(pub, sig, key_cache=None):
    """the core's strict_problem; without a key_cache of the caller, a key of 32 octets is computed once"""
    if key_cache is None and isinstance(pub, (bytes, bytearray)) and len(pub) == 32:
        # the core's two steps, with key_problem above: _KEYS is read and written here only, one step at a time. Given
        # to the core, which looks a key up and then reads it, it raised KeyError when another thread emptied it in between
        return key_problem(pub) or _core.r_problem(sig)
    return _core.strict_problem(pub, sig, key_cache)
