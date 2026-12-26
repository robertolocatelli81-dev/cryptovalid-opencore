# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.23 §17 rule 8 (2026-12-25): an element that cannot be read leaves a trace. A loop that selects elements by type
passed over one whose type (or the value it needs) could not be read, and the result stayed positive without a word."""
import hashlib
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cryptovalid_beacon as B  # noqa: E402
import cryptovalid_heterogeneous as H  # noqa: E402
import cryptovalid_ingest as ing  # noqa: E402
import cryptovalid_lotl as L  # noqa: E402
import fundcert_canonical as F  # noqa: E402
import fundcert_crosssource as X  # noqa: E402
import test_beacon_20261116 as TB  # noqa: E402
import test_cedulon as TC  # noqa: E402
import test_cryptovalid_witness as TW  # noqa: E402
import verifier  # noqa: E402
from test_lotl import _C1, _QC, _QTST, _ST, _fp, _svc, _tl  # noqa: E402


class Segment(unittest.TestCase):
    """§20 rule 10: an unsealed segment that is there and cannot be opened"""

    def archive(self, error, remove=False):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        w = ing.Ingestor(d, batch_size=4)
        for i in range(8):
            w.append({"i": i})
        w.close()
        self.assertTrue(ing.verify_archive(d)["ok"])          # positive control
        extra = os.path.join(d, "ledger-000001.jsonl")          # the active segment: the last one, no tree head
        with open(extra, "w", encoding="utf-8", newline="") as f:
            f.write("not an entry\n")
        real = verifier.open_regular

        def deny(path, *a, **k):
            if os.fspath(path) == extra:
                if remove:
                    os.remove(extra)
                raise error
            return real(path, *a, **k)
        with mock.patch.object(verifier, "open_regular", deny):
            return ing.verify_archive(d)

    def test_there_and_not_opened(self):
        for e in (PermissionError(13, "denied"), FileNotFoundError(2, "the target of a link"), OSError(5, "I/O error")):
            r = self.archive(e)
            self.assertFalse(r["ok"], r)
            self.assertEqual(r["failures"], [{"segment": "ledger-000001.jsonl", "reason": "unsealed_segment_chain_fail",
                                              "detail": f"unreadable: {type(e).__name__}"}])

    def test_a_link_to_nothing(self):
        # the real case, no mock: os.path.exists is False for it and os.path.lexists is True
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        w = ing.Ingestor(d, batch_size=4)
        for i in range(8):
            w.append({"i": i})
        w.close()
        self.assertTrue(ing.verify_archive(d)["ok"])          # positive control
        extra = os.path.join(d, "ledger-000001.jsonl")
        if os.path.lexists(extra):
            os.remove(extra)
        try:
            os.symlink(os.path.join(d, "nothing-here"), extra)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f"this system makes no symbolic link here: {e}")
        r = ing.verify_archive(d)
        self.assertFalse(r["ok"], r)
        self.assertEqual([f["segment"] for f in r["failures"]], ["ledger-000001.jsonl"])

    def test_gone_since_the_listing_control(self):
        self.assertTrue(self.archive(FileNotFoundError(2, "gone"), remove=True)["ok"])


@TC.NEEDS_CRYPTO
class Control(unittest.TestCase):
    """§20 rule 4: a signed control that is neither halt nor resume"""

    def run_with(self, record, value, effect_class="verax.control"):
        led = TC.VeraxLedger()

        def bend(plan):
            plan[record][1], plan[record][2] = effect_class, value
            return plan
        return led.verify(bend_plan=bend)

    def test_not_halt_not_resume(self):
        self.assertEqual(self.run_with(2, {"control": {"action": "halt"}})["result"], "VALID")   # positive control
        bad = [{"control": v} for v in ({"action": "HALT"}, {"action": ["halt"]}, {"action": None}, {}, "halt", ["halt"], 1, False)]
        for value in bad + [{}, {"control": None}, "halt", ["control"]]:
            r = self.run_with(2, value)
            self.assertEqual((r["result"], r["stage"]), ("INVALID", "control"), value)
        for value in bad:                                     # whatever the effectClass says
            self.assertEqual(self.run_with(5, value, "memory.get")["stage"], "control", value)

        led = TC.VeraxLedger()                                # the allow after a halt that cannot be read
        for action, why in (("halt", "control: record 3: an allow inside a halt window"), ("HALT", "control: record 2: a control that is neither")):
            r = led.verify(bend_plan=lambda p, a=action: p[:2] + [["allow", "verax.control", {"control": {"action": a}}],
                                                                  ["allow", "memory.get", {"p": 3}]] + p[4:])
            self.assertEqual((r["result"], r["stage"], r["why"][:len(why)]), ("INVALID", "control", why))

    def test_what_is_no_control_control(self):
        for value in ({"control": None}, {"p": 5}, "text", ["control"]):
            self.assertEqual(self.run_with(5, value, "memory.get")["result"], "VALID", value)
        self.assertEqual(self.run_with(3, {"control": "?"}, None)["result"], "VALID")      # a deny executes nothing


class TrustedList(unittest.TestCase):
    """§19 rule 5: a service that cannot be read as a QTST service or as another one is indeterminate"""
    AT = datetime(2026, 12, 25, tzinfo=timezone.utc)
    F1 = _fp(b"SERVICE-1-CERT")
    GOOD = _svc(_QTST, "granted", "2017-03-01T00:00:00Z", _C1)

    def status(self, svc):
        return L.qtst_status_at(svc if isinstance(svc, bytes) else _tl(svc), self.AT)

    def drop(self, svc, tag):
        return re.sub(f"<{tag}>[^<]*</{tag}>", "", svc, count=1)

    def test_unreadable_services(self):
        self.assertEqual(self.status(self.GOOD), {"granted": {self.F1}, "errors": {}})     # positive control
        old = [(_QTST, "granted", "2015-01-01T00:00:00Z", None)]
        cases = {
            "start malformed": _svc(_QTST, "granted", "not-a-date", _C1),
            "start absent": self.drop(self.GOOD, "StatusStartingTime"),
            "start malformed in the history": _svc(_QTST, "granted", "2017-03-01T00:00:00Z", _C1, [(_QTST, "granted", "x", None)]),
            "history type QTST, start malformed": _svc(_QC, "granted", "x", _C1, old),
            "type absent": self.drop(self.GOOD, "ServiceTypeIdentifier"),
            "type absent, start malformed": self.drop(_svc(_QTST, "granted", "x", _C1), "ServiceTypeIdentifier"),
            "type empty": _svc("", "granted", "2017-03-01T00:00:00Z", _C1),
            "status absent": self.drop(self.GOOD, "ServiceStatus"),
            "status in force absent": _svc(_QTST, "withdrawn", "2999-01-01T00:00:00Z", _C1, old).replace(
                f"<ServiceStatus>{_ST}granted</ServiceStatus>", ""),
            "no ServiceInformation": self.GOOD.replace("ServiceInformation>", "Other>"),
        }
        for name, svc in cases.items():
            self.assertEqual(self.status(svc), {"granted": set(), "errors": {self.F1: L.SERVICE_UNREADABLE}}, name)
        self.assertEqual(L.qualification(b"", set(), {self.F1: L.SERVICE_UNREADABLE}, signer_sha256=self.F1),
                         ("indeterminate", "service_unreadable"))

    def test_another_service_is_not_an_error_control(self):
        for svc in (_svc(_QC, "granted", "x", _C1), self.drop(_svc(_QC, "granted", "2017-03-01T00:00:00Z", _C1), "ServiceStatus"),
                    _svc(_QTST, "withdrawn", "2017-03-01T00:00:00Z", _C1), _svc(_QTST, "granted", "2999-01-01T00:00:00Z", _C1)):
            self.assertEqual(self.status(svc), {"granted": set(), "errors": {}}, svc)

    def test_certificate_not_base64(self):
        for bad in ("", " ", "***", "AAAAA"):
            with self.assertRaisesRegex(ValueError, "X509Certificate"):
                self.status(_svc(_QTST, "granted", "2017-03-01T00:00:00Z", bad))

    def test_pointer_without_location_or_type_is_logged(self):
        def ptr(loc, mime):
            return (f"<OtherTSLPointer>{loc}<AdditionalInformation><OtherInformation>{mime}</OtherInformation>"
                    "</AdditionalInformation></OtherTSLPointer>")
        loc = "<TSLLocation>https://a.example/{}.xml</TSLLocation>"
        mime = '<t:MimeType xmlns:t="http://uri.etsi.org/02231/v2/additionaltypes#">{}</t:MimeType>'
        xml, pdf = mime.format("application/vnd.etsi.tsl+xml"), mime.format("application/pdf")
        body = ptr(loc.format(1), xml) + ptr("", xml) + ptr(loc.format(2), "") + ptr(loc.format(3), mime.format("")) + ptr(loc.format(4), pdf)
        doc = f'<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">{body}</TrustServiceStatusList>'.encode()
        lines = []
        self.assertEqual(L.lotl_pointers(doc, lines.append), ["https://a.example/1.xml"])
        self.assertEqual(lines, ["LOTL pointer skip: no TSLLocation (unnamed)", "LOTL pointer skip: no MimeType (https://a.example/2.xml)",
                                 "LOTL pointer skip: no MimeType (https://a.example/3.xml)"])     # the PDF twin is another type, not unread
        lines.clear()                                         # the loader passes its log on
        with mock.patch.object(L, "_get", lambda *a: doc), mock.patch.object(L, "verify_list_signature", side_effect=[
                {"signer_sha256": "0", "sequence_number": 1}, ValueError("stop")]):
            L.load_qualified_status(log=lines.append, trusted_lotl_signers=["0" * 64])
        self.assertEqual(sum(x.startswith("LOTL pointer skip") for x in lines), 3, lines)


@TB.NEEDS_CRYPTO
class PaymentId(unittest.TestCase):
    """§17 rule 8: a payment entry whose payment_id cannot be compared"""

    def run_with(self, change):
        p = TB.pulse(2030303)
        d = TB.payment_datas(p)
        change(d[0])
        path = TB.write(self.td, "l.jsonl", TB.chain(d, TB.payment_ts(p)))
        return TB.run(path)

    def setUp(self):
        self.td = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.td, True)

    def test_not_compared(self):
        said = {"payment_id_uniqueness": B.SCOPE["payment_id_uniqueness"]}
        r = self.run_with(lambda d: None)                     # positive control
        self.assertEqual((r["status"], "payment_id_not_compared" in r), ("verified", False), r)
        self.assertNotIn(said, r["scope"]["does_not_prove"])
        changes = [lambda d, v=v: d.update(payment_id=v) for v in (TB.PIDS[1].upper(), None, 5, [TB.PIDS[1]], TB.PIDS[1] + " ")]
        changes += [lambda d: d.pop("payment_id")] + [lambda d, v=v: d.update(profile=v) for v in (None, [B.PAYMENT_PROFILE], 1)]
        for i, change in enumerate(changes):
            r = self.run_with(change)
            self.assertEqual((r["status"], r.get("payment_id_not_compared")), ("verified", [0]), i)
            self.assertIn(said, r["scope"]["does_not_prove"], i)
        self.assertNotIn("payment_id_not_compared", self.run_with(lambda d: d.update(profile="another/1")))   # another type
        r = self.run_with(lambda d: d.update(payment_id=TB.PIDS[1]))
        self.assertEqual((r["status"], r["reason"]), ("invalid", "payment_id_not_unique"))


class Attestation(unittest.TestCase):
    def test_entry_of_the_report(self):
        good = {"domain": "x"}
        for bad in (None, 1, "x", ["domain"], {"domain": None}, {"domain": ["x"]}, {"domain": 5}):
            r = H.verify_heterogeneous_anchor("a" * 64, [bad, good], min_domains=1, verifiers={"x": lambda a, d: True})
            self.assertEqual(r["per_domain"][0], {"domain": None, "ok": False, "note": "not an object with a string domain"}, bad)
            self.assertEqual((r["ok"], r["domains_verified"], len(r["per_domain"])), (True, 1, 2))


@TB.NEEDS_CRYPTO
class WitnessHistory(unittest.TestCase):
    """a rollback answered with "no proof" over a history that was not read whole says so"""

    def test_unreadable_lines_are_counted(self):
        C, W = TW.C, TW.W
        ls, ws = b"\x01" * 32, b"\x02" * 32
        lv = C.vkey(TW.LOG, C.TYPE_ED25519, C.pubkey_from_seed(ls))
        other = json.dumps({"origin": TW.LOG, "size": 5, "root_b64": "another root", "note": "n"}).encode() + b"\n"
        for damage, expected in ((lambda b: b, ("rollback", False, None)), (lambda b: b"\xff\n[1]\n\n" + b, ("rollback", False, 2)),
                                 (lambda b: b"\xff\n" + other + b, ("split-view", True, None))):   # a proof needs no such note
            d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
            st = os.path.join(d, "s.json")

            def ask(size, root, ts):
                note = C.sign_note(C.checkpoint_text(TW.LOG, size, hashlib.sha256(root).digest()), TW.LOG, ls)
                return W.witness_cosign(st, note, lv, "witness.example/w1", ws, None, ts)
            self.assertEqual(ask(8, b"8", 1_790_000_000)["stato"], "COSIGNED")
            with open(st + ".cosigned.jsonl", "rb") as f:
                b = f.read()
            with open(st + ".cosigned.jsonl", "wb") as f:
                f.write(damage(b))
            ev = ask(5, b"5", 1_790_000_001)["evidenza"]
            self.assertEqual((ev["tipo"], ev["prova"], ev.get("history_lines_unreadable")), expected)


class Holdings(unittest.TestCase):
    """spec/SPEC_FUNDCERT_CANONICAL.md: a row dropped is in `skipped`, one with a quantity is an alert"""
    CSV = "ISIN,Name,Shares\nUS0378331005,APPLE,10\n"
    SEC = "<invstOrSec><name>{}</name>{}</invstOrSec>"

    def audit(self, h, benign, material):
        a = F.audit_skips(h)
        self.assertEqual((a["n_positions"], a["benign_skipped"], a["material_dropped"], a["alert"]), (1, benign, material, material > 0), h)

    def test_csv(self):
        self.audit(F.parse_holdings_csv(self.CSV + ",,\n"), 0, 0)      # positive control; an empty row is no row
        for row in ("IE00B,CASH,-", "IE00B,CASH,", "IE00B,CASH", "The fund's documents apply", "IE00B,CASH, "):
            self.audit(F.parse_holdings_csv(self.CSV + row + "\n"), 1, 0)
        for row in (",FUTURE,5", "IE00B,X,1O0", "IE00B,X,n/a", "IE00B,X,NaN", "IE00B,X,Infinity"):
            self.audit(F.parse_holdings_csv(self.CSV + row + "\n"), 0, 1)
        self.assertEqual(F.parse_holdings_csv(self.CSV + "IE00B,X,1O0\n").skipped,
                         [{"name": "X", "identifier": "IE00B", "has_quantity": True, "reason": "quantity_not_read"}])
        for bad in ("ISIN,Name,Quantity\nUS0378331005,APPLE,10\n", "Id,Name,Shares\nUS0378331005,APPLE,10\n", ""):
            with self.assertRaisesRegex(ValueError, "column not found"):
                F.parse_holdings_csv(bad)

    def test_nport(self):
        def h(*rows):
            good = self.SEC.format("APPLE", "<cusip>037833100</cusip><balance>10</balance>")
            return F.parse_nport_xml("<r>" + good + "".join(rows) + "</r>")
        self.audit(h(), 0, 0)
        self.audit(h(self.SEC.format("X", "<cusip>037833100</cusip>"), self.SEC.format("X", "")), 2, 0)
        self.audit(h(self.SEC.format("X", "<balance>5</balance>"), self.SEC.format("X", "<cusip>1</cusip><balance>5 units</balance>")), 0, 2)

    def test_ncsr(self):
        row = "<tr>" + "<td>{}</td>" * 3 + "</tr>"
        doc = ("Alpha Index Fund Financial Statements Schedule of Investments " + row.format("Name", "Shares", "Value ($000)")
               + row.format("Technology (30.0%)", "", "") + row.format("Apple Inc.", "10", "20") + "{}Statement of Assets")
        self.audit(F.parse_ncsr_soi(doc.replace("{}", ""), "Alpha Index Fund"), 2, 0)
        self.audit(F.parse_ncsr_soi(doc.replace("{}", row.format("1", "Services", "")), "Alpha Index Fund"), 3, 0)   # a note mark
        for cells in (("Beta Corp.", "1O0", "20"), ("Beta Corp.", "1,23", "20"), ("Beta Corp.", "\u0661", "20"), ("Beta Corp.", "(100)", "20"),
                      ("Beta Corp.", "\u2014", "300"), ("Beta Corp.", "100", "(20)")):
            h = F.parse_ncsr_soi(doc.replace("{}", row.format(*cells)), "Alpha Index Fund")
            self.audit(h, 2, 1)
            self.assertEqual(h.skipped[2], {"name": " ".join(cells), "identifier": "", "has_quantity": True, "reason": "not_read"})

    def test_every_dropped_row_is_shown_and_counted_by_reason(self):
        h = F.parse_holdings_csv(self.CSV + ",FUTURE,5\n" * 12 + "IE00B,X,1O0\n" + "IE00B,CASH,-\n" * 3)
        a = F.audit_skips(h)
        self.assertEqual((a["material_dropped"], len(a["material"])), (13, 13))
        self.assertEqual(a["by_reason"], {"no_identifier": 12, "no_quantity": 3, "quantity_not_read": 1})
        h.skipped = [{"name": "CASH", "identifier": "", "has_quantity": True}, {"name": "note", "identifier": "", "has_quantity": False}]
        a = F.audit_skips(h)      # the entries of a caller that says no reason
        self.assertEqual((a["material_dropped"], a["benign_skipped"], a["by_reason"]), (1, 1, {"not_said": 2}))

    def test_xlsx(self):
        """the SSGA reader, by the rule of the CSV one: no silent empty basket, a quantity that is not a number is an alert"""
        def h(*rows):
            sheet = "".join("<row>" + "".join(f"<c><v>{c}</v></c>" if c is not None else "<c/>" for c in r) + "</row>" for r in rows)
            path = os.path.join(d, "h.xlsx")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("xl/worksheets/sheet1.xml", '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                           f"<sheetData>{sheet}</sheetData></worksheet>")
            return F.parse_ssga_xlsx(path)
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        top = (("Ticker Symbol:", "SPY"), ("Holdings:", "As of 25-Dec-2026"), ("Name", "Ticker", "Identifier", "Weight", "Shares Held"))
        good = ("APPLE", "AAPL", "037833100", "7.1", "10")
        self.audit(h(*top, good), 0, 0)
        self.assertEqual(h(*top, good).positions, [F.Position("037833100", "CUSIP", "10", name="APPLE", weight="7.1")])
        self.audit(h(*top, good, (), (None,), ("a footer of one cell",), ("CASH", "-", "X", "0", "-"), ("CASH", "-", "X", "0", None)), 3, 0)
        self.audit(h(*top, good, ("CASH", "-", None, "0", "5"), ("X", "X", "1", "0", "1O0"), ("X", "X", "1", "0", "NaN")), 0, 3)
        for bad in ((), top[:2], (*top[:2], top[2][:4], good), (*top[:2], ("Name", "Shares Held"), good)):
            with self.assertRaisesRegex(ValueError, "header not found"):
                h(*bad)

    def test_ncsr_what_comes_before_the_first_row_is_not_a_row(self):
        """cells outside any row, before the first `<tr>`: neither a holding nor a skipped row"""
        doc = ("Alpha Index Fund Financial Statements Schedule of Investments <td>Gamma Corp.</td><td>7</td><td>9</td>"
               "<tr><td>Beta Corp.</td><td>100</td><td>300</td></tr>Statement of Assets")
        h = F.parse_ncsr_soi(doc, "Alpha Index Fund")
        self.assertEqual(([(p.name, p.quantity) for p in h.positions], h.skipped), ([("Beta Corp.", "100")], []))

    def ncsr(self, cells, before=""):
        doc = ("Alpha Index Fund Financial Statements Schedule of Investments " + before + "<tr>" + "".join(f"<td>{c}</td>" for c in cells)
               + "</tr>Statement of Assets")
        h = F.parse_ncsr_soi(doc, "Alpha Index Fund")
        self.assertEqual(len(h.positions) + len(h.skipped), 1 + before.count("<tr>"))
        self.assertTrue(all(s["reason"] == "not_read" or not F.audit_skips(F.Holdings("", "", "", skipped=[s]))["alert"] for s in h.skipped))
        return [(p.name, p.quantity) for p in h.positions] or h.skipped[-1]["reason"]

    def test_ncsr_the_derivatives(self):
        """a row of a table of futures, swaps or options: counted, no alert; under that heading nothing is a holding"""
        row = "<tr><td>{}</td></tr>".format
        future, one, unread = ("E-mini S&P 500", "March 2026", "9", "4,582", "(1)"), ("Beta Corp.", "100", "300"), ("Beta Corp.", "1O0", "300")
        self.assertEqual([self.ncsr(c) for c in (future, one, unread)], ["not_read", [("Beta Corp.", "100")], "not_read"])
        for title in ("Futures Contracts", "Long Futures Contracts", "Over-the-Counter Total Return Swaps", "Options Purchased (0.0%)",
                      "Call Swaptions", "Options Written", "Forward Currency Contracts", "Centrally Cleared Credit Default Swaps"):
            self.assertEqual([self.ncsr(c, row(title)) for c in (future, one, unread)], ["derivative", "not_read", "not_read"], title)
            self.assertEqual(self.ncsr(("223", "(103)"), row(title)), "derivative")
            self.assertEqual(self.ncsr(future, row(title) + row("(1,001)")), "derivative")      # a subtotal closes nothing
            self.assertEqual(self.ncsr(one, f"<tr><td>{title}</td><td>Value</td></tr>"), [("Beta Corp.", "100")])   # columns
            closed = row(title) + "<tr><td>Total Options</td><td>5</td></tr>"
            self.assertEqual([self.ncsr(c, closed) for c in (future, one)], ["not_read", [("Beta Corp.", "100")]], title)
        for text in ("Common Stocks (99.8%)", "2 Swaps are valued daily.", "Optionsxpress Holdings", "Options Clearing Corp."):
            self.assertEqual([self.ncsr(c, row(text)) for c in (future, one)], ["not_read", [("Beta Corp.", "100")]], text)

    def test_ncsr_time_is_linear_in_the_text(self):
        """16000 `<tr>` without `</tr>` took 8.0 s, 14.7 s with a `<td>` each (0.34.0 before this change, 2026-12-26)"""
        head = "Alpha Index Fund Financial Statements Schedule of Investments "
        for start, unit in (("", "<tr>"), ("", "<tr><td>"), ("<tr>", "<td>"), ("", "<tr"), ("<tr><td>", "<"), ("<tr>", "<td>*</td>"), ("<tr><td>", "*")):
            t = time.perf_counter()
            F.parse_ncsr_soi(head + start + unit * (64000 if ">" in unit else 256000) + " Statement of Assets", "Alpha Index Fund")
            self.assertLess(time.perf_counter() - t, 20, unit)      # quadratic: over 120 s for the first two

    def test_ncsr_a_row_or_a_cell_that_is_not_closed(self):
        """HTML allows it (</tr>, </td> are optional): it ends where the next one starts"""
        head = "Alpha Index Fund Financial Statements Schedule of Investments "
        for rows in ("<tr><td>Beta Corp.<td>100<td>300<tr><td>Gamma Corp.<td>7<td>8", "<TR><TD>Beta Corp.</TD><TD>100</TD><TD>300</TD></TR>"
                     "<Tr><tH>Gamma Corp.</Th><td>7</td><td>8</td></tr>",
                     "<TR><TD>Beta Corp.<TD>100<TD>300</TR>x<TR><TD>Gamma Corp.</TD>x<TD>7</TD>x<TD>8</TD>x</TR>"):
            h = F.parse_ncsr_soi(head + rows + " <p>Statement of Assets", "Alpha Index Fund")
            self.assertEqual([(p.name, p.quantity) for p in h.positions], [("Beta Corp.", "100"), ("Gamma Corp.", "7")], h)

    def test_ncsr_the_rows_of_the_filings(self):
        """the shapes counted on 2026-12-26 in three reports of Vanguard funds (SEC EDGAR, 22 funds)"""
        for cells, want in (
                (("Linde plc", "14,687,739", "7,622,055"), ("Linde plc", "14687739")),
                (("*,1,2", "Korro Bio Inc. CVR", "1,246,700", "2,445"), ("Korro Bio Inc. CVR", "1246700")),
                (("*,2", "Bowl America Inc.", "505", "\u2014"), ("Bowl America Inc.", "505")),
                (("*", "MarketAxess Holdings Inc.", "222,147", "$", "33,000"), ("MarketAxess Holdings Inc.", "222147")),
                (("a", "Beta Corp.", "100", "$300"), ("Beta Corp.", "100")), (("Beta Corp.", "100", "$ 300.5"), ("Beta Corp.", "100")),
                (("Value Line Inc.", "7", "1"), ("Value Line Inc.", "7")),
                (("3,4", "Vanguard Market Liquidity Fund, 3.682% (Cost $5)", "146,468,718", "14,645,407"),
                 ("Vanguard Market Liquidity Fund, 3.682% (Cost $5)", "146468718")),
                (("3,5", "Freddie Mac Gold Pool", "2.000%", "1/1/2028\u201312/1/2031", "6,366", "6,174"), ("Freddie Mac Gold Pool", "6366")),
                (("3", "African Development Bank", "5.750%", "Perpetual", "3,900", "3,911"), ("African Development Bank", "3900")),
                (("Total Common Stocks (Cost $819,357,447)", "2,293,576,235"), "total"),      # the value alone
                (("E-mini NASDAQ 100 Index", "September 2026", "11", "6,715", "123"), "not_read"),   # contracts, notional, value
                (("Arbor Realty Trust Inc.", "2/1/2027", "GSI", "2,580", "(3.620 )", "126", "\u2014"), "not_read"),
                (("Other Assets and Liabilities\u2014Net (-0.4%)", "(9,916,132 )"), "total"),
                (("Common Stocks (99.8%)",), "heading"), (("36,081,565",), "total"), (("Shares", "Market  Value\u2022    ($000)"), "heading"),
                (("Coupon", "Maturity Date", "Face Amount ($000)", "Market Value\u2022 ($000)"), "heading"),
                (("Market Value\u2022 ($000)", "1", "2"), "not_read"), (("Value", "1", "2"), "not_read"), (("Shares", "1", "2"), "not_read"),
                (("Technology (30.0%)", "10", "20"), "not_read"), (("Sold short:", "10", "20"), "not_read"),
                (("1", "Includes partial positions"), "heading"), (("\u2022", "See Note A"), "heading"),
                (("*", "RH", "165,578", "29,663"), ("RH", "165578")), (("3M", "10", "20"), ("3M", "10")), (("BP", "10", "20"), ("BP", "10")),
                (("Total Investments", "100,000", "99,000"), "not_read"), (("Net Assets (100%)", "82,115,762"), "total"),
                (("Total Rights (Cost $1)", "\u2014"), "total"), (("Beta Corp.", "300"), "not_read"), (("Beta Corp.", "\u2014"), "not_read"),
                (("100", "Beta Corp.", "\u2014"), "not_read"), (("100", "Beta Corp.", "5", "300"), "not_read"),
                (("A", "Beta Corp.", "100", "300"), "not_read"), (("100", "300"), "not_read"), (("*", "100", "300"), "not_read"), (("5", "300"), "not_read"),
                (("Reference Entity", "Notional Amount ($000)", "Rate Received (Paid)1 (%)", "Amount (000)1"), "heading"),
                (("Beta Corp.", "1O0", "2O"), "not_read"), (("Total Rights", "n/a 5"), "not_read"), (("Net Assets", "1", "2"), "not_read")):
            self.assertEqual(self.ncsr(cells), [want] if isinstance(want, tuple) else want, cells)

    def test_ncsr_the_value_is_never_the_quantity(self):
        """every row of up to four cells after the name: a quantity only where the row has one reading, and then the first"""
        number = {"1,234.5": "1234.5", "1,234": "1234", "7": "7"}
        other = ("\u2014", "(5)", "1.234,5", "1O0", "n/a", "")
        dropped = ("$", "4.250%", "11/15/34")
        for n in range(5):
            for tail in itertools.product((*number, *other, *dropped), repeat=n):
                kept = [c for c in tail if c and c not in dropped]
                one = len(kept) == 2 and kept[0] in number and (kept[1] in number or kept[1] == "\u2014")
                got = self.ncsr(("Beta Corp.", *tail))
                self.assertEqual(got, [("Beta Corp.", number[kept[0]])] if one
                                 else "not_read" if any(re.search("[0-9]|\u2014", c) for c in kept) else "heading", tail)

    def test_crosssource_says_it(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        paths = []
        for name, text in (("a.csv", self.CSV), ("b.csv", self.CSV + "IE00B,X,1O0\n")):
            paths.append(os.path.join(d, name))
            with open(paths[-1], "w", encoding="utf-8", newline="") as f:
                f.write(text)
        said = []
        with mock.patch.object(X, "emit", lambda s, *a: said.append(s)):
            X.main([paths[0], "csv", paths[1], "csv"])
        self.assertTrue(any("source_B: 1 MATERIAL POSITIONS dropped" in s for s in said), said)
        self.assertFalse(any("source_A: " in s for s in said), said)

    def test_a_quantity_is_a_finite_number(self):
        for q in ("NaN", "Infinity", "-inf", "sNaN"):
            with self.assertRaises(ValueError):
                F.digest(F.Holdings("F", "d", "s", [F.Position("US0378331005", "ISIN", q)]))

    def test_valuation_totals(self):
        doc = "<r><totAssets>10</totAssets><totLiabs>4</totLiabs><netAssets>6</netAssets>{}</r>"
        a = F.attest_valuation(F.parse_nport_valuation(doc.format("<valUSD>9</valUSD>")))
        self.assertEqual((a["identity_ok"], a["coverage_ok"]), (True, True))         # positive control
        self.assertIsNone(F.attest_valuation(F.parse_nport_valuation(doc.format("")))["coverage_ok"])
        for tag in ("totAssets", "totLiabs", "netAssets"):
            with self.assertRaisesRegex(ValueError, tag):
                F.parse_nport_valuation(doc.format("").replace(tag, "other"))


if __name__ == "__main__":
    unittest.main()
