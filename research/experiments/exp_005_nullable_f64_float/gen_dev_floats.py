#!/usr/bin/env python3
"""Generate 5 diverse, deterministic Dev variable-precision float CSV benchmarks
for exp_005 (H12) WITHOUT touching or inspecting any Held-Out files."""

from __future__ import annotations

import math
import random
import struct
from datetime import date, timedelta
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "dev_data"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def f32_widen(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", x))[0]


def gen_stocks_f64_nulls(path: Path, n_rows: int = 16_000) -> None:
    """Multi-stock daily series with true f64 prices, correlated OHLC + AdjClose,
    interleaved tickers, and ~15% empty null cells (pre-IPO / missing quotes)."""
    rng = random.Random(20260501)
    tickers = ["ALPHA", "BETA", "GAMMA", "DELTA", "EPSIL", "ZETA"]
    # Different start rows simulate pre-IPO null periods + random missing days
    start_row = {t: idx * 600 for idx, t in enumerate(tickers)}
    prices = {t: rng.uniform(15.0, 420.0) for t in tickers}
    split_factors = {t: 1.0 for t in tickers}
    d = date(2005, 1, 3)

    with path.open("w", newline="\n") as f:
        f.write("Date,Ticker,Open,High,Low,Close,AdjClose,Return,VolRatio\n")
        for i in range(n_rows):
            tk = tickers[i % len(tickers)]
            if i % len(tickers) == 0:
                d += timedelta(days=1)
            if i < start_row[tk] or rng.random() < 0.08:
                # Empty null cells for price columns
                f.write(f"{d.isoformat()},{tk},,,,,,,\n")
                continue

            # Occasional stock split changes adj_close multiplier piecewise-constantly
            if i in (4800, 9600, 12000):
                split_factors[tk] *= 0.5

            prev = prices[tk]
            ret = rng.gauss(0.0003, 0.018)
            o = prev * (1.0 + rng.gauss(0.0, 0.004))
            c = o * (1.0 + ret)
            h = max(o, c) * (1.0 + abs(rng.gauss(0.0, 0.007)))
            lo = min(o, c) * (1.0 - abs(rng.gauss(0.0, 0.007)))
            adj = c * split_factors[tk] * 0.987654321
            vol_ratio = rng.lognormvariate(0.0, 0.35)
            prices[tk] = max(1.0, c)

            # Mix occasional single-cell missing AdjClose or exact integer-valued float
            adj_s = "" if rng.random() < 0.03 else repr(adj)
            o_s = repr(float(round(o))) if rng.random() < 0.02 else repr(o)
            f.write(
                f"{d.isoformat()},{tk},{o_s},{repr(h)},{repr(lo)},{repr(c)},{adj_s},{repr(ret)},{repr(vol_ratio)}\n"
            )


def gen_stocks_f32promo_nulls(path: Path, n_rows: int = 12_000) -> None:
    """Finance CSV where prices originated as float32 and were widened to Python float64
    strings (15-17 digits with 29 trailing zero mantissa bits) + ~12% empty null cells."""
    rng = random.Random(20260502)
    cols = ["A_px", "B_px", "C_px", "D_px", "E_px", "F_px", "G_px"]
    state = [rng.uniform(8.0, 250.0) for _ in cols]
    start_at = [0, 0, 800, 1500, 2200, 3000, 4000]
    d = date(1995, 1, 2)

    with path.open("w", newline="\n") as f:
        f.write("Date," + ",".join(cols) + "\n")
        for i in range(n_rows):
            d += timedelta(days=1)
            row = [d.isoformat()]
            for c_idx in range(len(cols)):
                if i < start_at[c_idx] or rng.random() < 0.04:
                    row.append("")
                else:
                    # Slight cross-series correlation (market factor)
                    mkt = rng.gauss(0.0002, 0.01)
                    state[c_idx] = max(0.5, state[c_idx] * (1.0 + mkt + rng.gauss(0.0, 0.012)))
                    row.append(repr(f32_widen(state[c_idx])))
            f.write(",".join(row) + "\n")


def gen_scientific_sensors(path: Path, n_rows: int = 20_000) -> None:
    """Smooth continuous scientific/IoT telemetry in full IEEE-754 f64 with occasional
    nulls, NaNs, and Python scientific notation (1e-05)."""
    rng = random.Random(20260503)
    lat = 37.77492951234567
    lon = -122.41941559876543
    pressure = 101325.123456789

    with path.open("w", newline="\n") as f:
        f.write("seq,t_sec,lat,lon,temp_c,pressure_pa,flux_small\n")
        for i in range(n_rows):
            t = i * 0.05 + rng.gauss(0.0, 1e-6)
            lat += 1.2e-5 * math.cos(i * 0.002) + rng.gauss(0.0, 2e-7)
            lon += 1.5e-5 * math.sin(i * 0.002) + rng.gauss(0.0, 2e-7)
            temp = 21.5 + 3.2 * math.sin(i * 0.0008) + rng.gauss(0.0, 0.005)
            pressure += rng.gauss(0.0, 0.15)
            flux = abs(1e-5 * (1.0 + 0.5 * math.sin(i * 0.01)) + rng.gauss(0.0, 2e-7))

            lat_s = "" if rng.random() < 0.03 else repr(lat)
            lon_s = "" if lat_s == "" else repr(lon)
            temp_s = "NaN" if rng.random() < 0.005 else repr(temp)
            f.write(f"{i},{repr(t)},{lat_s},{lon_s},{temp_s},{repr(pressure)},{repr(flux)}\n")


def gen_ml_gaussian_uncorr(path: Path, n_rows: int = 10_000) -> None:
    """Adversarial uncorrelated high-entropy N(0,1) IEEE-754 floats + 2% non-canonical
    formatting outliers (trailing zeros, -0.0, +0.5) + 5% nulls."""
    rng = random.Random(20260504)
    with path.open("w", newline="\n") as f:
        f.write("id," + ",".join(f"f{k}" for k in range(8)) + "\n")
        for i in range(n_rows):
            row = [str(i)]
            for k in range(8):
                r = rng.random()
                if r < 0.05:
                    row.append("")
                elif r < 0.06:
                    row.append(f"{rng.gauss(0.0, 1.0):.4f}0")  # non-canonical trailing zero
                elif r < 0.065:
                    row.append("-0.0")
                else:
                    row.append(repr(rng.gauss(0.0, 1.0)))
            f.write(",".join(row) + "\n")


def gen_short_var_decimals(path: Path, n_rows: int = 20_000) -> None:
    """Anti-trap dataset: short variable-precision decimals (1-4 decimal places + integers + nulls)
    where naive binary f64 conversion would expand 4-5 ASCII bytes into 8 pseudorandom binary bytes."""
    rng = random.Random(20260505)
    with path.open("w", newline="\n") as f:
        f.write("id,price,tax,discount,weight,score\n")
        for i in range(n_rows):
            if rng.random() < 0.10:
                price = ""
            else:
                # 1 or 2 decimal places, trailing zero stripped (like 12.3, 12.34, 15)
                v = round(rng.uniform(1.0, 200.0), rng.choice([0, 1, 2]))
                price = f"{v:g}"
            tax = "" if rng.random() < 0.08 else f"{round(rng.uniform(0.1, 25.0), rng.choice([1, 2])):g}"
            disc = f"{round(rng.uniform(0.0, 0.5), rng.choice([1, 2, 3])):g}"
            wt = f"{round(rng.uniform(0.5, 50.0), rng.choice([1, 2])):g}"
            sc = f"{round(rng.uniform(0.0, 100.0), rng.choice([0, 1])):g}"
            f.write(f"{i},{price},{tax},{disc},{wt},{sc}\n")


if __name__ == "__main__":
    targets = [
        ("dev_stocks_f64_nulls.csv", gen_stocks_f64_nulls),
        ("dev_stocks_f32promo_nulls.csv", gen_stocks_f32promo_nulls),
        ("dev_scientific_sensors.csv", gen_scientific_sensors),
        ("dev_ml_gaussian_uncorr.csv", gen_ml_gaussian_uncorr),
        ("dev_short_var_decimals.csv", gen_short_var_decimals),
    ]
    for name, fn in targets:
        p = OUT_DIR / name
        fn(p)
        print(f"Generated {name:32s}  {p.stat().st_size:>10,d} B")
