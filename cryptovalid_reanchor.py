# SPDX-License-Identifier: AGPL-3.0-or-later
"""
CryptoValid · re-ancoraggio schedulato + ALERT di decadimento — annichila W4.

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

W4 (misurato 2026-08-19): su RPC pubblici gratuiti un anchor onesto perde testimoni col tempo (publicnode
aveva PRUNATO un anchor di 73.8 giorni; strict min_witnesses>=2 fallisce già a ~2.5 mesi). L'evidenza non
sparisce dalla chain, ma diventa INACCESSIBILE via RPC pubblici → l'auto-DoS dell'evidenza.

Fix (chiusura ingegneristica, revisione indipendente): ri-ancorare lo stesso digest PRIMA della finestra di pruning
misurata, e ALLERTARE quando un anchor è già sotto soglia. Questo modulo DECIDE e ALLERTA; NON spende: il
re-ancoraggio è una nuova tx on-chain = HUMAN-GATED (confine sulla spesa irreversibile). La finestra di
default (75 giorni) è ancorata alla MISURA (pruning osservato ~74gg), non a un'ipotesi — ri-misurabile con
cryptovalid_pruning_probe e da aggiornare quando la sonda-cron accumula la curva.

HONEST-SCOPE: pianifica il rinnovo dell'ACCESSIBILITÀ dell'evidenza; non prova né la veridicità (W1) né
sostituisce un archive dedicato (l'alternativa forte resta un nodo full-archive / servizio a pagamento).
Stdlib only. La sonda è iniettabile (`probe_fn=`) per test ermetici.
"""
import sys as _sys_0203
if __name__ == "__main__":   # 0.20.3: run as a command, never write the bytecode cache: CPython 3.9 and 3.11 write
    _sys_0203.dont_write_bytecode = True   # a .pyc with one raw write; cut by a file size limit, every later run died (13/10/2026)
    _L0210 = type(__loader__)   # 0.21.0: a .pyc already cut (CPython 3.9/3.11 installed one) is compiled from the source
    if _L0210.__name__ == "SourceFileLoader":   # instead of failing every later run (EOFError: marshal data too short)
        def _get_code_0210(self, fullname, _get_code=_L0210.get_code):
            try:
                return _get_code(self, fullname)
            except (EOFError, ValueError):
                path = self.get_filename(fullname)
                return self.source_to_code(self.get_data(path), path)
        _L0210.get_code = _get_code_0210
import json
from typing import Callable, Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads


def assess(retention: Dict, age_days: Optional[float], min_witnesses: int = 2,
           pruning_window_days: float = 75.0, warn_margin_days: float = 15.0) -> Dict:
    """Da una retention (output di pruning_probe.probe_retention) + età, decide status e needs_reanchor.
      - 'decayed'  : testimoni < min_witnesses ORA → l'evidenza è GIÀ sotto soglia (ALERT critico).
      - 'decaying' : ancora abbastanza testimoni ma l'età è entro `warn_margin` dalla finestra di pruning
                     → ri-ancorare PROATTIVAMENTE prima che diventi inaccessibile.
      - 'healthy'  : giovane e con testimoni sufficienti."""
    witnesses = retention.get("witnesses_with_tx", 0)
    if witnesses < min_witnesses:
        return {"status": "decayed", "needs_reanchor": True, "witnesses": witnesses,
                "reason": f"{witnesses} witnesses < {min_witnesses} required: the evidence is already below the threshold"}
    if age_days is not None and age_days >= (pruning_window_days - warn_margin_days):
        return {"status": "decaying", "needs_reanchor": True, "witnesses": witnesses,
                "reason": f"age {age_days:.0f} days, within {warn_margin_days:.0f} days of the pruning window "
                          f"(~{pruning_window_days:.0f} days): re-anchor before it becomes inaccessible"}
    return {"status": "healthy", "needs_reanchor": False, "witnesses": witnesses,
            "reason": "enough witnesses and far from the pruning window"}


def plan(anchors: List[Dict], probe_fn: Callable[[str], Dict], now_ts: float,
         min_witnesses: int = 2, pruning_window_days: float = 75.0,
         warn_margin_days: float = 15.0) -> Dict:
    """anchors: [{signature, anchored_ts?}]. probe_fn(signature)->retention. now_ts: epoch (passato da
    fuori: niente clock qui, per determinismo/riproducibilità). Ritorna il piano + il conteggio per stato."""
    items = []
    for a in anchors:
        ret = probe_fn(a["signature"])
        age = None
        if a.get("anchored_ts") is not None:
            age = round((now_ts - a["anchored_ts"]) / 86400.0, 1)
        v = assess(ret, age, min_witnesses, pruning_window_days, warn_margin_days)
        items.append({"signature": a["signature"], "age_days": age, **v})
    summary = {"decayed": 0, "decaying": 0, "healthy": 0}
    for it in items:
        summary[it["status"]] += 1
    return {
        "items": items,
        "summary": summary,
        "to_reanchor": [it["signature"] for it in items if it["needs_reanchor"]],
        "alert": summary["decayed"] > 0,      # almeno un anchor già sotto soglia → ALERT
        "honest_scope": ("plans the renewal of the evidence's ACCESSIBILITY (re-anchoring is a HUMAN-GATED on-chain "
                         "transaction, not automatic); it does not prove that the content is true (W1) nor replace "
                         "a dedicated archive. The window comes from a MEASUREMENT, not an assumption."),
    }


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import Parser, emit, read_text_regular, receipt_cli
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import Parser, emit, read_text_regular, receipt_cli


@receipt_cli
def main(argv=None):
    import sys
    p = Parser(prog="cryptovalid-reanchor",
                                description="Assess the decay of an anchor and say whether to re-anchor it.")
    p.add_argument("retention_json", help="JSON file with at least {\"witnesses_with_tx\": N}")
    p.add_argument("--age-days", type=float, required=True)
    p.add_argument("--min-witnesses", type=int, default=2)
    a = p.parse_args(sys.argv[1:] if argv is None else argv)
    if a.min_witnesses < 1:   # SPEC §17 rule 9: under a threshold of 0 no anchor is ever below it
        p.error("--min-witnesses: an integer of at least 1")
    ret = json_loads(read_text_regular(a.retention_json))   # SPEC §5 step 0: opened once without blocking
    r = assess(ret, a.age_days, a.min_witnesses)
    emit(json.dumps(r, ensure_ascii=False, indent=1))
    return 1 if r["needs_reanchor"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
