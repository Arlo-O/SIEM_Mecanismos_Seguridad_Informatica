import unittest

from src.prioritization import feature_extractor as fx
from src.prioritization.scoring_engine import (
    WEIGHTS, FindingType, Status, classify, compute_score)


class TestNormalization(unittest.TestCase):
    def test_ranges(self):
        self.assertAlmostEqual(fx.severity_from_rule_level(15), 1.0)
        self.assertAlmostEqual(fx.severity_from_cvss(9.8), 0.98)
        self.assertAlmostEqual(fx.criticality_from_inventory(5), 1.0)
        self.assertEqual(fx.frequency_from_count(25, k=10), 1.0)  # saturación
        self.assertEqual(fx.frequency_from_count(0), 0.0)

    def test_missing_is_none_not_zero(self):
        self.assertIsNone(fx.criticality_from_inventory(None))
        self.assertIsNone(fx.exploitability_from_evidence("unknown"))
        self.assertEqual(fx.exploitability_from_evidence("none_found"), 0.0)
        self.assertEqual(fx.exploitability_from_evidence("known"), 1.0)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            fx.severity_from_rule_level(16)
        with self.assertRaises(ValueError):
            fx.exposure_from_inventory("marciana")


class TestScoring(unittest.TestCase):
    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(WEIGHTS.values()), 1.0)

    # T-01: ejemplo manual EJ-1 de docs/scoring_specification.md
    def test_t01_alert_with_known_asset(self):
        r = compute_score(FindingType.ALERT, {
            "severity": fx.severity_from_rule_level(10),
            "criticality": fx.criticality_from_inventory(5),
            "exposure": fx.exposure_from_inventory("Interna"),
            "frequency": fx.frequency_from_count(8)})
        self.assertEqual(r.status, Status.SCORED)
        self.assertAlmostEqual(r.score, 0.709375, places=6)
        self.assertEqual(r.priority, "Atender pronto")

    # T-02: EJ-2
    def test_t02_vulnerability(self):
        r = compute_score(FindingType.VULNERABILITY, {
            "severity": fx.severity_from_cvss(9.8),
            "criticality": fx.criticality_from_inventory(5),
            "exposure": fx.exposure_from_inventory("Interna"),
            "exploitability": fx.exploitability_from_evidence("known")})
        self.assertAlmostEqual(r.score, 0.868333, places=6)
        self.assertEqual(r.priority, "Atender inmediatamente")

    # T-03: EJ-4
    def test_t03_sca_ignores_frequency_and_exploitability(self):
        r = compute_score(FindingType.SCA, {
            "severity": 0.5, "criticality": 0.8, "exposure": 0.25,
            "frequency": 1.0, "exploitability": 1.0})
        self.assertEqual(r.excluded["frequency"], "no_aplica")
        self.assertEqual(r.excluded["exploitability"], "no_aplica")
        self.assertAlmostEqual(r.score, 0.553571, places=6)
        self.assertEqual(r.priority, "Atender pronto")

    # T-04
    def test_t04_unknown_asset_alert_requires_manual_review(self):
        r = compute_score(FindingType.ALERT, {
            "severity": 0.9, "criticality": None, "exposure": None, "frequency": 0.5})
        self.assertEqual(r.status, Status.INSUFFICIENT_DATA)
        self.assertIsNone(r.priority)
        self.assertIn("criticality:dato_ausente", r.flags)
        self.assertIn("revision_manual", r.flags)

    def test_t04_unknown_asset_vulnerability_is_scored_but_flagged(self):
        r = compute_score(FindingType.VULNERABILITY, {
            "severity": 0.98, "criticality": None, "exposure": None, "exploitability": 1.0})
        self.assertEqual(r.status, Status.SCORED)
        self.assertAlmostEqual(r.score, 0.988, places=6)
        self.assertIn("criticality:dato_ausente", r.flags)

    def test_unknown_exploitability_is_not_zero(self):
        a = compute_score(FindingType.VULNERABILITY, {
            "severity": 0.75, "criticality": 0.4, "exposure": 0.25, "exploitability": None})
        b = compute_score(FindingType.VULNERABILITY, {
            "severity": 0.75, "criticality": 0.4, "exposure": 0.25, "exploitability": 0.0})
        self.assertNotEqual(a.score, b.score)
        self.assertIn("exploitability:dato_ausente", a.flags)

    def test_missing_severity_not_evaluable(self):
        r = compute_score(FindingType.ALERT, {"severity": None, "criticality": 1.0})
        self.assertEqual(r.status, Status.NOT_EVALUABLE)

    # T-05 (parte de datos): un registro inválido no detiene el lote
    def test_t05_bad_record_does_not_stop_batch(self):
        batch = [
            (FindingType.ALERT, {"severity": 2.0, "criticality": 0.5}),  # inválido
            (FindingType.ALERT, {"severity": 0.5, "criticality": 0.5,
                                 "exposure": 0.5, "frequency": 0.5}),
        ]
        results, errors = [], []
        for ftype, f in batch:
            try:
                results.append(compute_score(ftype, f))
            except ValueError as e:
                errors.append(str(e))
        self.assertEqual(len(errors), 1)
        self.assertEqual(len(results), 1)

    # T-06
    def test_t06_boundary_exactly_050_is_atender_pronto(self):
        r = compute_score(FindingType.ALERT, {
            "severity": 0.5, "criticality": 0.5, "exposure": 0.5, "frequency": 0.5})
        self.assertEqual(r.score, 0.5)
        self.assertEqual(r.priority, "Atender pronto")

    def test_all_thresholds(self):
        cases = [(0.0, "Informativo"), (0.249999, "Informativo"), (0.25, "Revisar"),
                 (0.4999, "Revisar"), (0.50, "Atender pronto"), (0.7499, "Atender pronto"),
                 (0.75, "Atender inmediatamente"), (1.0, "Atender inmediatamente")]
        for s, expected in cases:
            self.assertEqual(classify(s), expected, s)

    # T-07: EJ-5
    def test_t07_reproducible_and_explainable(self):
        f1 = {"severity": 0.8, "criticality": 1.0, "exposure": 0.75, "frequency": 0.3}
        f2 = {"severity": 0.4, "criticality": 0.4, "exposure": 0.25, "frequency": 0.3}
        r1a = compute_score(FindingType.ALERT, f1)
        r1b = compute_score(FindingType.ALERT, f1)
        r2 = compute_score(FindingType.ALERT, f2)
        self.assertEqual(r1a, r1b)
        self.assertGreater(r1a.score, r2.score)
        self.assertEqual(set(r1a.weights_used),
                         {"severity", "criticality", "exposure", "frequency"})
        self.assertAlmostEqual(sum(r1a.weights_used.values()), 1.0)

    def test_invalid_weights_rejected(self):
        with self.assertRaises(ValueError):
            compute_score(FindingType.ALERT, {"severity": 0.5}, weights={
                "severity": 0.5, "criticality": 0.5, "exposure": 0.5,
                "frequency": 0.0, "exploitability": 0.0})


if __name__ == "__main__":
    unittest.main()
