---
name: business-kpi-formulas
description: KPI formulas for restaurant cost-control reporting. Use when calculating COGS, usage variance, labor ratios, prime cost, thresholds, and action labels in deterministic audits.
---

# Business KPI Formulas

Use these formulas for weekly operations audits.

## COGS

- `opening_inventory_value = opening_qty * unit_cost`
- `closing_inventory_value = closing_qty * unit_cost`
- `actual_cogs = opening_inventory_value + purchases_value - closing_inventory_value`
- `cogs_pct_of_revenue = actual_cogs / total_revenue`

Thresholds used in this task:
- food: `0.32`
- beverage: `0.25`
- dry goods: `0.15`

Flag: `ALERT` if category COGS percentage exceeds threshold.

## Theoretical vs Actual Usage

- `theoretical_usage_qty = sum(qty_sold * recipe_qty)`
- `actual_usage_qty = opening_qty + purchase_qty - closing_qty`
- `variance_pct = (actual_usage_qty - theoretical_usage_qty) / theoretical_usage_qty`

Flag: `investigate` if `abs(variance_pct) > 0.08`.

## Labor

- `overtime_premium = overtime_hours * hourly_rate * 0.5`
- `daily_labor_cost = sum(hours * hourly_rate + overtime_premium)`
- `labor_pct_of_revenue = daily_labor_cost / daily_revenue`

Flag: `ALERT` if labor percentage exceeds `0.35`.

Jordan weekend logic for this task: Friday and Saturday.

## Prime Cost

- `prime_cost = cogs + labor`
- `prime_cost_pct = prime_cost / revenue`

Action mapping:
- `On Track` if `<= 0.60`
- `Monitor` if `> 0.60` and `<= 0.65`
- `Immediate Action` if `> 0.65`

See `references/formulas.md` for compact formula card.
