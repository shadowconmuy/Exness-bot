import ast
import math
import unittest
from pathlib import Path


def load_cash_grid_risk_multiplier():
    source = (Path(__file__).resolve().parents[1] / "bot.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="bot.py")
    node = next(
        item for item in tree.body
        if isinstance(item, ast.FunctionDef) and item.name == "cash_grid_risk_multiplier"
    )
    isolated = ast.Module(body=[node], type_ignores=[])
    namespace = {"math": math}
    exec(compile(isolated, "bot.py", "exec"), namespace)
    return namespace["cash_grid_risk_multiplier"]


class CashGridRiskSizingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.multiplier = staticmethod(load_cash_grid_risk_multiplier())

    def test_first_entry_uses_full_configured_risk(self):
        self.assertEqual(self.multiplier(0, 0.0, 1000.0, 2.0), 1.0)

    def test_each_additional_grid_level_reduces_risk(self):
        values = [self.multiplier(level, 0.0, 1000.0, 2.0) for level in range(10)]
        self.assertTrue(all(0.10 <= value <= 1.0 for value in values))
        self.assertTrue(all(a >= b for a, b in zip(values, values[1:])))

    def test_basket_drawdown_reduces_risk_further(self):
        no_loss = self.multiplier(2, 0.0, 1000.0, 2.0)
        partial_loss = self.multiplier(2, -10.0, 1000.0, 2.0)
        full_loss_budget = self.multiplier(2, -20.0, 1000.0, 2.0)
        self.assertGreater(no_loss, partial_loss)
        self.assertGreater(partial_loss, full_loss_budget)

    def test_profit_does_not_increase_grid_risk(self):
        self.assertEqual(
            self.multiplier(3, 100.0, 1000.0, 2.0),
            self.multiplier(3, 0.0, 1000.0, 2.0),
        )

    def test_invalid_inputs_fail_closed_to_minimum_multiplier(self):
        self.assertEqual(self.multiplier(0, float("nan"), 1000.0, 2.0), 0.10)
        self.assertEqual(self.multiplier(0, 0.0, 0.0, 2.0), 0.10)


if __name__ == "__main__":
    unittest.main()
