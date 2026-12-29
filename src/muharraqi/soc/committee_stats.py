"""Pure-Python statistical evaluation and CV-tuned A2 classifier for LocalSOC.

Implements every statistical procedure specified by the revised LocalSOC
committee protocol using only the Python standard library (zero extra heavy
dependencies, deterministic and reproducible on an 8 GB CPU-only laptop):

  - Regularized incomplete beta function & exact Clopper-Pearson binomial CIs
    (two-sided 95% CI and one-sided 95% upper bound) for rare missed attacks.
  - Wilson score 95% CI for benign queue reduction reference checks.
  - Exact two-sided McNemar's test on paired binary triage decisions.
  - Cluster-aware (scenario / script-family) paired percentile bootstrap
    (B = 10,000 resamples, fixed seed) for both O1 targets:
      1. Benign queue reduction: Delta_BQ = (BQ(A0) - BQ(X)) / BQ(A0) >= 20%
      2. Extra missed malicious cases: Delta_FN = FN(X) - FN(A0) <= 2
  - L2-regularized logistic regression (baseline A2 and optional Arm E router)
    with feature standardization and Stratified 5-fold scenario-grouped CV.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from muharraqi.soc.models import SigmaAlert, WindowsLogEvent

__all__ = [
    "A2CVResult",
    "A2LogisticClassifier",
    "BootstrapCI",
    "ClopperPearsonCI",
    "TargetEvaluation",
    "clopper_pearson_ci",
    "clopper_pearson_upper",
    "clustered_bootstrap_bq_reduction",
    "clustered_bootstrap_delta_fn",
    "clustered_bootstrap_paired_diff",
    "extract_case_features",
    "mcnemar_exact_test",
    "stratified_group_kfold_splits",
    "tune_a2_with_grouped_cv",
    "wilson_ci",
]

# ---------------------------------------------------------------------------
# 1. Exact special functions for Clopper-Pearson & Binomial tests (stdlib)
# ---------------------------------------------------------------------------

def _betacf(a: float, b: float, x: float) -> float:
    """Lentz continued fraction evaluation of regularized incomplete beta."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _betainc(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    ln_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(ln_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _beta_ppf(q: float, a: float, b: float) -> float:
    """Inverse CDF (quantile) of Beta(a, b) via bisection to 1e-10 precision."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if _betainc(a, b, mid) < q:
            lo = mid
        else:
            hi = mid
        if hi - lo < 1e-11:
            break
    return 0.5 * (lo + hi)


@dataclass(frozen=True, slots=True)
class ClopperPearsonCI:
    k: int
    n: int
    rate: float
    ci_low: float
    ci_high: float
    one_sided_upper_95: float
    cases_low: float
    cases_high: float
    one_sided_upper_cases: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "k": self.k,
            "n": self.n,
            "rate": round(self.rate, 4),
            "ci_low": round(self.ci_low, 4),
            "ci_high": round(self.ci_high, 4),
            "one_sided_upper_95": round(self.one_sided_upper_95, 4),
            "cases_low": round(self.cases_low, 2),
            "cases_high": round(self.cases_high, 2),
            "one_sided_upper_cases": round(self.one_sided_upper_cases, 2),
        }


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact one-sided (1 - alpha) Clopper-Pearson upper bound on p."""
    if n <= 0:
        return 1.0
    if k >= n:
        return 1.0
    return _beta_ppf(1.0 - alpha, k + 1.0, n - k)


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> ClopperPearsonCI:
    """Exact two-sided (1 - alpha) Clopper-Pearson CI and one-sided upper bound."""
    if n <= 0:
        return ClopperPearsonCI(0, 0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0)
    k = max(0, min(n, int(k)))
    lo = 0.0 if k == 0 else _beta_ppf(alpha / 2.0, float(k), float(n - k + 1))
    hi = 1.0 if k == n else _beta_ppf(1.0 - alpha / 2.0, float(k + 1), float(n - k))
    up95 = clopper_pearson_upper(k, n, alpha=alpha)
    return ClopperPearsonCI(
        k=k,
        n=n,
        rate=k / n,
        ci_low=lo,
        ci_high=hi,
        one_sided_upper_95=up95,
        cases_low=lo * n,
        cases_high=hi * n,
        one_sided_upper_cases=up95 * n,
    )


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (z = 1.96 at alpha=0.05)."""
    if n <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054 if abs(alpha - 0.05) < 1e-9 else 1.6448536269514722
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact_test(b: int, c: int) -> float:
    """Exact two-sided McNemar test p-value from discordant pair counts (b, c)."""
    total = b + c
    if total == 0:
        return 1.0
    m = min(b, c)
    # Binomial(total, 0.5) tail using log-space sum to prevent overflow.
    log_half_n = -total * math.log(2.0)
    ln_fact_n = math.lgamma(total + 1)
    tail = 0.0
    for i in range(m + 1):
        ln_p = ln_fact_n - math.lgamma(i + 1) - math.lgamma(total - i + 1) + log_half_n
        tail += math.exp(ln_p)
    return min(1.0, 2.0 * tail)


# ---------------------------------------------------------------------------
# 2. Cluster-aware (scenario / script-family) paired percentile bootstrap
# ---------------------------------------------------------------------------

def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


@dataclass(frozen=True, slots=True)
class BootstrapCI:
    point_estimate: float
    ci_low: float
    ci_high: float
    one_sided_upper_95: float
    n_resamples: int
    n_clusters: int
    seed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "point_estimate": round(self.point_estimate, 4),
            "ci_low": round(self.ci_low, 4),
            "ci_high": round(self.ci_high, 4),
            "one_sided_upper_95": round(self.one_sided_upper_95, 4),
            "n_resamples": self.n_resamples,
            "n_clusters": self.n_clusters,
            "seed": self.seed,
        }


@dataclass(frozen=True, slots=True)
class TargetEvaluation:
    """Explicit committee O1 target assessment with 95% confidence bounds."""

    bq_a0: float
    bq_arm: float
    bq_reduction_bootstrap: BootstrapCI
    bq_wilson_ref_95: tuple[float, float]
    target1_status: str  # "clearly_met" | "suggestive" | "not_met"
    delta_fn_count: int
    malicious_total: int
    delta_fn_bootstrap: BootstrapCI
    delta_fnr_bootstrap: BootstrapCI
    extra_missed_clopper_pearson: ClopperPearsonCI
    target2_within_threshold: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "bq_a0": round(self.bq_a0, 4),
            "bq_arm": round(self.bq_arm, 4),
            "bq_reduction_bootstrap": self.bq_reduction_bootstrap.to_dict(),
            "bq_wilson_ref_95": [round(self.bq_wilson_ref_95[0], 4), round(self.bq_wilson_ref_95[1], 4)],
            "target1_status": self.target1_status,
            "delta_fn_count": self.delta_fn_count,
            "malicious_total": self.malicious_total,
            "delta_fn_bootstrap": self.delta_fn_bootstrap.to_dict(),
            "delta_fnr_bootstrap": self.delta_fnr_bootstrap.to_dict(),
            "extra_missed_clopper_pearson": self.extra_missed_clopper_pearson.to_dict(),
            "target2_within_threshold": self.target2_within_threshold,
        }


def _group_indices(clusters: Sequence[str]) -> list[list[int]]:
    buckets: dict[str, list[int]] = defaultdict(list)
    for idx, cid in enumerate(clusters):
        buckets[cid].append(idx)
    return [buckets[k] for k in sorted(buckets)]


def clustered_bootstrap_bq_reduction(
    a0_in_queue: Sequence[bool],
    arm_in_queue: Sequence[bool],
    cluster_ids: Sequence[str],
    *,
    n_resamples: int = 10_000,
    seed: int = 42,
) -> BootstrapCI:
    """Cluster-aware paired percentile bootstrap for (BQ(A0) - BQ(X)) / BQ(A0)."""
    groups = _group_indices(cluster_ids)
    n_c = len(groups)
    a0_tot = sum(1 for x in a0_in_queue if x)
    arm_tot = sum(1 for x in arm_in_queue if x)
    point = ((a0_tot - arm_tot) / a0_tot) if a0_tot else 0.0
    if n_c == 0:
        return BootstrapCI(point, 0.0, 0.0, 0.0, 0, 0, seed)

    g_a0 = [sum(1 for i in g if a0_in_queue[i]) for g in groups]
    g_arm = [sum(1 for i in g if arm_in_queue[i]) for g in groups]

    rng = random.Random(seed)
    samples: list[float] = []
    for _ in range(n_resamples):
        s_a0 = 0
        s_arm = 0
        for _j in range(n_c):
            pick = rng.randrange(n_c)
            s_a0 += g_a0[pick]
            s_arm += g_arm[pick]
        samples.append(((s_a0 - s_arm) / s_a0) if s_a0 else 0.0)
    samples.sort()
    return BootstrapCI(
        point_estimate=point,
        ci_low=_quantile(samples, 0.025),
        ci_high=_quantile(samples, 0.975),
        one_sided_upper_95=_quantile(samples, 0.95),
        n_resamples=n_resamples,
        n_clusters=n_c,
        seed=seed,
    )


def clustered_bootstrap_delta_fn(
    a0_missed: Sequence[bool],
    arm_missed: Sequence[bool],
    cluster_ids: Sequence[str],
    *,
    n_resamples: int = 10_000,
    seed: int = 42,
) -> tuple[BootstrapCI, BootstrapCI]:
    """Cluster-aware paired bootstrap for Delta_FN = FN(X)-FN(A0) and Delta_FNR."""
    groups = _group_indices(cluster_ids)
    n_c = len(groups)
    n_tot = len(a0_missed)
    pt_fn = sum(1 for x in arm_missed if x) - sum(1 for x in a0_missed if x)
    pt_fnr = (pt_fn / n_tot) if n_tot else 0.0
    if n_c == 0:
        z_fn = BootstrapCI(float(pt_fn), 0.0, 0.0, 0.0, 0, 0, seed)
        z_fnr = BootstrapCI(pt_fnr, 0.0, 0.0, 0.0, 0, 0, seed)
        return z_fn, z_fnr

    g_diff = [
        sum(1 for i in g if arm_missed[i]) - sum(1 for i in g if a0_missed[i])
        for g in groups
    ]
    g_sz = [len(g) for g in groups]

    rng = random.Random(seed)
    fn_samples: list[float] = []
    fnr_samples: list[float] = []
    for _ in range(n_resamples):
        d = 0
        m = 0
        for _j in range(n_c):
            pick = rng.randrange(n_c)
            d += g_diff[pick]
            m += g_sz[pick]
        fn_samples.append(float(d))
        fnr_samples.append((d / m) if m else 0.0)
    fn_samples.sort()
    fnr_samples.sort()
    return (
        BootstrapCI(
            point_estimate=float(pt_fn),
            ci_low=_quantile(fn_samples, 0.025),
            ci_high=_quantile(fn_samples, 0.975),
            one_sided_upper_95=_quantile(fn_samples, 0.95),
            n_resamples=n_resamples,
            n_clusters=n_c,
            seed=seed,
        ),
        BootstrapCI(
            point_estimate=pt_fnr,
            ci_low=_quantile(fnr_samples, 0.025),
            ci_high=_quantile(fnr_samples, 0.975),
            one_sided_upper_95=_quantile(fnr_samples, 0.95),
            n_resamples=n_resamples,
            n_clusters=n_c,
            seed=seed,
        ),
    )


def clustered_bootstrap_paired_diff(
    vals_a: Sequence[float],
    vals_b: Sequence[float],
    cluster_ids: Sequence[str],
    *,
    n_resamples: int = 10_000,
    seed: int = 42,
) -> BootstrapCI:
    """Generic clustered paired bootstrap for mean(A) - mean(B)."""
    groups = _group_indices(cluster_ids)
    n_c = len(groups)
    n_tot = len(vals_a)
    point = ((sum(vals_a) - sum(vals_b)) / n_tot) if n_tot else 0.0
    if n_c == 0:
        return BootstrapCI(point, 0.0, 0.0, 0.0, 0, 0, seed)
    g_diff = [sum(vals_a[i] - vals_b[i] for i in g) for g in groups]
    g_sz = [len(g) for g in groups]
    rng = random.Random(seed)
    samples: list[float] = []
    for _ in range(n_resamples):
        s_d = 0.0
        s_n = 0
        for _j in range(n_c):
            pick = rng.randrange(n_c)
            s_d += g_diff[pick]
            s_n += g_sz[pick]
        samples.append((s_d / s_n) if s_n else 0.0)
    samples.sort()
    return BootstrapCI(
        point_estimate=point,
        ci_low=_quantile(samples, 0.025),
        ci_high=_quantile(samples, 0.975),
        one_sided_upper_95=_quantile(samples, 0.95),
        n_resamples=n_resamples,
        n_clusters=n_c,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# 3. Baseline A2: Pure-Python L2 Logistic Regression + StratifiedGroupKFold
# ---------------------------------------------------------------------------

_SEVERITY_SCORE = {"low": 0.25, "medium": 0.5, "high": 0.8, "critical": 1.0}

_MALICIOUS_TOKENS = (
    "-enc", "encodedcommand", "hidden", "bypass", "downloadstring", "iex",
    "mimikatz", "procdump", "lsass", "comsvcs", "minidump", "sekurlsa",
    "vssadmin", "delete shadows", "wbadmin", "wevtutil", "cl security",
    "disablerealtimemonitoring", "set-mppreference", "mshta", "http://",
    "https://", "reg save", "hklm\\sam", "hklm\\system", "ntdsutil",
    "createremotethread", "urlcache", "-split", "certutil.exe -urlcache",
    "net user /add", "wmic", "process call create", "rundll32", "javascript:",
    "currentversion\\run", "schtasks /create", "dcsync", "kerberoast",
)

# Generic, vendor/tool-level benign indicators only. Dataset-authoring artefacts such as
# "signed", "read-only", "audit-only", "maintenance", "healthcheck" or "diagnostics" were
# REMOVED in committee revision v2 because they leaked labels from synthetic templates.
_BENIGN_TOKENS = (
    "msiexec /i", "msiexec.exe /i", "robocopy", "gpupdate", "dism", "sfc /scannow",
    "ipconfig", "nslookup", "netstat", "git pull", "pip install", "npm ci",
    "dotnet build", "msbuild", "wsus", "ccmexec", "intune",
)

FEATURE_NAMES: tuple[str, ...] = (
    "sigma_matched",
    "sigma_severity",
    "malicious_token_hits",
    "benign_token_hits",
    "event_count",
    "has_parent_office_or_web",
    "has_encoded_or_obfuscated",
    "is_system_or_admin",
    "has_network_event",
    "has_lsass_or_sam_target",
    "has_registry_run_target",
    "cmd_length_norm",
    "has_temp_or_appdata_path",
    "has_benign_admin_path",
)


def extract_case_features(
    events: Sequence[WindowsLogEvent],
    alerts: Sequence[SigmaAlert],
) -> list[float]:
    """Extract label-free telemetry features for classifier A2 (zero leakage)."""
    text_parts: list[str] = []
    parents: list[str] = []
    users: list[str] = []
    targets: list[str] = []
    max_cmd_len = 0
    has_net = 0.0
    for ev in events:
        text_parts.append(ev.searchable_text().lower())
        parents.append(ev.parent_image.lower())
        users.append(ev.user.lower())
        targets.append(f"{ev.target_image} {ev.target_object} {ev.target_filename}".lower())
        max_cmd_len = max(max_cmd_len, len(ev.command_line))
        if ev.event_id == 3 or ev.destination_ip:
            has_net = 1.0

    blob = " ".join(text_parts)
    parent_blob = " ".join(parents)
    user_blob = " ".join(users)
    target_blob = " ".join(targets)

    sigma_matched = 1.0 if alerts else 0.0
    sigma_sev = max((_SEVERITY_SCORE.get(a.severity.lower(), 0.4) for a in alerts), default=0.0)
    mal_hits = float(sum(1 for t in _MALICIOUS_TOKENS if t in blob))
    ben_hits = float(sum(1 for t in _BENIGN_TOKENS if t in blob))
    office_parent = 1.0 if any(x in parent_blob for x in ("winword", "excel", "outlook", "w3wp")) else 0.0
    obf = 1.0 if any(x in blob for x in ("-enc", "encodedcommand", "frombase64", "char(", "-w hidden", "headless")) else 0.0
    priv_user = 1.0 if any(x in user_blob for x in ("system", "admin", "svc_")) else 0.0
    lsass_sam = 1.0 if any(x in target_blob or x in blob for x in ("lsass", "\\sam", "\\system", "ntds.dit")) else 0.0
    reg_run = 1.0 if "currentversion\\run" in target_blob or "currentversion\\run" in blob else 0.0
    temp_path = 1.0 if any(x in blob for x in ("\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\")) else 0.0
    admin_path = 1.0 if any(x in blob for x in ("\\program files\\", "\\program files (x86)\\")) else 0.0

    return [
        sigma_matched,
        sigma_sev,
        min(mal_hits, 6.0) / 6.0,
        min(ben_hits, 6.0) / 6.0,
        min(float(len(events)), 10.0) / 10.0,
        office_parent,
        obf,
        priv_user,
        has_net,
        lsass_sam,
        reg_run,
        min(float(max_cmd_len), 400.0) / 400.0,
        temp_path,
        admin_path,
    ]


class A2LogisticClassifier:
    """Standardized L2-regularized binary logistic regression (pure Python)."""

    def __init__(self, *, l2_reg: float = 1.0, lr: float = 0.25, epochs: int = 350) -> None:
        self.l2_reg = l2_reg
        self.lr = lr
        self.epochs = epochs
        self.means: list[float] = []
        self.stds: list[float] = []
        self.weights: list[float] = []
        self.bias: float = 0.0

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z >= 35.0:
            return 1.0
        if z <= -35.0:
            return 0.0
        return 1.0 / (1.0 + math.exp(-z))

    def _standardize(self, row: Sequence[float]) -> list[float]:
        return [(row[j] - self.means[j]) / self.stds[j] for j in range(len(row))]

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> A2LogisticClassifier:
        n = len(X)
        if n == 0:
            return self
        d = len(X[0])
        self.means = [sum(row[j] for row in X) / n for j in range(d)]
        self.stds = []
        for j in range(d):
            var = sum((row[j] - self.means[j]) ** 2 for row in X) / n
            self.stds.append(math.sqrt(var) if var > 1e-12 else 1.0)
        Xs = [self._standardize(row) for row in X]
        self.weights = [0.0] * d
        self.bias = 0.0

        for _ in range(self.epochs):
            grad_w = [0.0] * d
            grad_b = 0.0
            for i in range(n):
                z = self.bias + sum(self.weights[j] * Xs[i][j] for j in range(d))
                err = self._sigmoid(z) - float(y[i])
                grad_b += err
                for j in range(d):
                    grad_w[j] += err * Xs[i][j]
            inv_n = 1.0 / n
            self.bias -= self.lr * (grad_b * inv_n)
            for j in range(d):
                reg_term = self.l2_reg * self.weights[j] * inv_n
                self.weights[j] -= self.lr * (grad_w[j] * inv_n + reg_term)
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> list[float]:
        d = len(self.weights)
        if d == 0:
            return [0.5 for _ in X]
        out: list[float] = []
        for row in X:
            xs = self._standardize(row)
            z = self.bias + sum(self.weights[j] * xs[j] for j in range(d))
            out.append(self._sigmoid(z))
        return out


def stratified_group_kfold_splits(
    y: Sequence[int],
    groups: Sequence[str],
    *,
    n_splits: int = 5,
) -> list[tuple[list[int], list[int]]]:
    """Stratified Group K-Fold ensuring zero group overlap across folds."""
    group_to_indices: dict[str, list[int]] = defaultdict(list)
    for idx, g in enumerate(groups):
        group_to_indices[g].append(idx)

    pos_groups: list[tuple[int, str]] = []
    neg_groups: list[tuple[int, str]] = []
    for g in sorted(group_to_indices):
        idxs = group_to_indices[g]
        pos_cnt = sum(1 for i in idxs if y[i] == 1)
        if pos_cnt >= len(idxs) / 2:
            pos_groups.append((len(idxs), g))
        else:
            neg_groups.append((len(idxs), g))

    pos_groups.sort(key=lambda t: (-t[0], t[1]))
    neg_groups.sort(key=lambda t: (-t[0], t[1]))

    actual_splits = max(2, min(n_splits, len(group_to_indices)))
    fold_groups: list[list[str]] = [[] for _ in range(actual_splits)]
    fold_pos = [0] * actual_splits
    fold_neg = [0] * actual_splits

    for sz, g in pos_groups:
        target = min(range(actual_splits), key=lambda k: (fold_pos[k], fold_pos[k] + fold_neg[k], k))
        fold_groups[target].append(g)
        fold_pos[target] += sz
    for sz, g in neg_groups:
        target = min(range(actual_splits), key=lambda k: (fold_neg[k], fold_pos[k] + fold_neg[k], k))
        fold_groups[target].append(g)
        fold_neg[target] += sz

    splits: list[tuple[list[int], list[int]]] = []
    for k in range(actual_splits):
        val_set = set(fold_groups[k])
        train_idx = [i for i, g in enumerate(groups) if g not in val_set]
        val_idx = [i for i, g in enumerate(groups) if g in val_set]
        splits.append((train_idx, val_idx))
    return splits


@dataclass(frozen=True, slots=True)
class A2CVResult:
    best_l2_reg: float
    best_threshold: float
    cascade_t_low: float
    cascade_t_high: float
    n_splits: int
    cv_oof_f1: float
    cv_oof_recall: float
    cv_oof_benign_reduction: float
    cv_oof_fn: int
    fitted_model: A2LogisticClassifier

    def summary(self) -> dict[str, Any]:
        return {
            "best_l2_reg": self.best_l2_reg,
            "best_threshold": round(self.best_threshold, 3),
            "cascade_t_low": round(self.cascade_t_low, 3),
            "cascade_t_high": round(self.cascade_t_high, 3),
            "n_splits": self.n_splits,
            "cv_oof_f1": round(self.cv_oof_f1, 4),
            "cv_oof_recall": round(self.cv_oof_recall, 4),
            "cv_oof_benign_reduction": round(self.cv_oof_benign_reduction, 4),
            "cv_oof_fn": self.cv_oof_fn,
        }


def tune_a2_with_grouped_cv(
    X_dev: Sequence[Sequence[float]],
    y_dev: Sequence[int],
    groups_dev: Sequence[str],
    *,
    n_splits: int = 5,
    l2_grid: Sequence[float] = (0.1, 0.5, 1.0, 2.5, 5.0),
    max_dev_fn: int = 1,
) -> A2CVResult:
    """Select A2 L2 regularization and threshold via StratifiedGroupKFold OOF."""
    splits = stratified_group_kfold_splits(y_dev, groups_dev, n_splits=n_splits)
    best_score = (-1.0, -1.0, -1.0)
    best_l2 = l2_grid[0]
    best_oof: list[float] = [0.5] * len(y_dev)
    best_thr = 0.5
    best_stats = (0.0, 0.0, 0.0, 0)

    n_ben = sum(1 for yi in y_dev if yi == 0)

    for l2 in l2_grid:
        oof = [0.5] * len(y_dev)
        for tr, va in splits:
            clf = A2LogisticClassifier(l2_reg=l2).fit([X_dev[i] for i in tr], [y_dev[i] for i in tr])
            probs = clf.predict_proba([X_dev[i] for i in va])
            for idx, p in zip(va, probs, strict=True):
                oof[idx] = p

        # Sweep candidate thresholds maximizing benign reduction subject to low FN.
        for thr_int in range(20, 81, 5):
            thr = thr_int / 100.0
            tp = fp = fn = tn = 0
            for p, yi in zip(oof, y_dev, strict=True):
                pred = 1 if p >= thr else 0
                if yi == 1 and pred == 1:
                    tp += 1
                elif yi == 1 and pred == 0:
                    fn += 1
                elif yi == 0 and pred == 1:
                    fp += 1
                else:
                    tn += 1
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            ben_red = (tn / n_ben) if n_ben else 0.0
            safety_ok = 1.0 if fn <= max_dev_fn else 0.0
            key = (safety_ok, f1, ben_red)
            if key > best_score:
                best_score = key
                best_l2 = l2
                best_oof = list(oof)
                best_thr = thr
                best_stats = (f1, rec, ben_red, fn)

    # Derive conservative optional cascade thresholds (t_low, t_high) from OOF probs.
    t_low = max(0.10, round(best_thr - 0.25, 2))
    t_high = min(0.90, round(best_thr + 0.25, 2))
    # Guarantee no obvious malicious dev sample falls strictly below t_low when possible.
    pos_probs = [p for p, yi in zip(best_oof, y_dev, strict=True) if yi == 1]
    if pos_probs:
        t_low = min(t_low, max(0.05, round(min(pos_probs) - 0.02, 2)))

    final_clf = A2LogisticClassifier(l2_reg=best_l2).fit(X_dev, y_dev)
    return A2CVResult(
        best_l2_reg=best_l2,
        best_threshold=best_thr,
        cascade_t_low=t_low,
        cascade_t_high=t_high,
        n_splits=len(splits),
        cv_oof_f1=best_stats[0],
        cv_oof_recall=best_stats[1],
        cv_oof_benign_reduction=best_stats[2],
        cv_oof_fn=best_stats[3],
        fitted_model=final_clf,
    )
