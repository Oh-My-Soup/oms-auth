//! Usage-aware candidate ranking (`usage_pct`, `reserve_pct`, health score, priority) and
//! side-effect-free `dry_balance` preview (`[P0-04]`).

use std::cmp::Ordering;

use oms_contracts::{ProviderAccountAffinity, SessionId};
use serde::{Deserialize, Serialize};

use crate::{
    error::AuthError,
    pool::filter::AccountPoolFilter,
    types::{AccountIdentityKey, CredentialId, ProviderId, StoredCredentialMeta},
};

/// Default reserve headroom percentage (`10%`): accounts with `remaining_pct <= reserve_pct`
/// yield to cooler siblings before drawing down their reserve.
pub const DEFAULT_RESERVE_PCT: f64 = 10.0;

/// Primary short-window usage threshold (`85%`) above which an account is considered hot and
/// yields to cooler siblings to avoid imminent mid-session rate limits.
pub const HOT_PRIMARY_WINDOW_PCT: f64 = 85.0;

/// Default healthy score for a newly observed or healthy account (`1.0`).
pub const DEFAULT_HEALTH_SCORE: f64 = 1.0;

/// Floating-point tie tolerance for usage and health comparisons.
const METRIC_EPSILON: f64 = 1e-6;

/// Configured per-account routing policy (`priority`, `reserve_pct`, `disabled`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AccountRoutingPolicy {
    /// Higher values are preferred ahead of lower-priority siblings (default `0`).
    pub priority: i32,
    /// Remaining-quota reserve threshold in `[0.0, 100.0]` (default `10.0`).
    pub reserve_pct: f64,
    /// When `true`, this account is excluded from routing selection.
    pub disabled: bool,
}

impl Default for AccountRoutingPolicy {
    fn default() -> Self {
        Self {
            priority: 0,
            reserve_pct: DEFAULT_RESERVE_PCT,
            disabled: false,
        }
    }
}

impl AccountRoutingPolicy {
    /// Validate policy bounds fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), AuthError> {
        if !self.reserve_pct.is_finite() || !(0.0..=100.0).contains(&self.reserve_pct) {
            return Err(AuthError::InvalidPolicy(format!(
                "reserve_pct must be finite and within 0.0..=100.0, got {}",
                self.reserve_pct
            )));
        }
        Ok(())
    }
}

/// Observed usage and health snapshot for a single account credential.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AccountUsageMetrics {
    /// Overall utilization percentage in `[0.0, 100.0]`, or `None` when unmeasured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_pct: Option<f64>,
    /// Short-window utilization percentage (e.g. 5h window) in `[0.0, 100.0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_window_usage_pct: Option<f64>,
    /// Long-window utilization percentage (e.g. 7d window) in `[0.0, 100.0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_window_usage_pct: Option<f64>,
    /// Account reliability / health score in `[0.0, 1.0]` (`1.0` = completely healthy).
    pub health_score: f64,
    /// Optional quota window reset timestamp in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_unix_ms: Option<u64>,
    /// Observation timestamp in Unix epoch milliseconds.
    pub measured_at_unix_ms: u64,
}

impl Default for AccountUsageMetrics {
    fn default() -> Self {
        Self {
            usage_pct: None,
            primary_window_usage_pct: None,
            secondary_window_usage_pct: None,
            health_score: DEFAULT_HEALTH_SCORE,
            resets_at_unix_ms: None,
            measured_at_unix_ms: 0,
        }
    }
}

impl AccountUsageMetrics {
    /// Validate all numeric bounds fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), AuthError> {
        for (field, maybe_pct) in [
            ("usage_pct", self.usage_pct),
            ("primary_window_usage_pct", self.primary_window_usage_pct),
            (
                "secondary_window_usage_pct",
                self.secondary_window_usage_pct,
            ),
        ] {
            if let Some(pct) = maybe_pct {
                if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                    return Err(AuthError::InvalidPolicy(format!(
                        "{field} must be finite and within 0.0..=100.0, got {pct}"
                    )));
                }
            }
        }
        if !self.health_score.is_finite() || !(0.0..=1.0).contains(&self.health_score) {
            return Err(AuthError::InvalidPolicy(format!(
                "health_score must be finite and within 0.0..=1.0, got {}",
                self.health_score
            )));
        }
        Ok(())
    }

    /// Effective usage percentage (maximum of finite measured windows clamped to `[0.0, 100.0]`,
    /// or `None` if unmeasured).
    #[must_use]
    pub fn effective_usage_pct(&self) -> Option<f64> {
        [
            self.usage_pct,
            self.primary_window_usage_pct,
            self.secondary_window_usage_pct,
        ]
        .into_iter()
        .flatten()
        .filter(|pct| pct.is_finite())
        .map(|pct| pct.clamp(0.0, 100.0))
        .reduce(f64::max)
    }

    /// Returns `true` when remaining headroom (`100.0 - effective_usage_pct`) is at or below
    /// `reserve_pct`.
    #[must_use]
    pub fn is_in_reserve(&self, reserve_pct: f64) -> bool {
        let effective_reserve = normalize_metric(reserve_pct, 0.0, 100.0, DEFAULT_RESERVE_PCT);
        self.effective_usage_pct().is_some_and(|used| {
            let remaining = (100.0 - used).max(0.0);
            remaining <= effective_reserve + METRIC_EPSILON
        })
    }

    /// Returns `true` when the primary short window is hot (`>= 85%`).
    #[must_use]
    pub fn is_hot_window(&self) -> bool {
        self.primary_window_usage_pct
            .filter(|used| used.is_finite())
            .is_some_and(|used| used.clamp(0.0, 100.0) >= HOT_PRIMARY_WINDOW_PCT - METRIC_EPSILON)
    }
}

/// Session affinity state of a ranked candidate with respect to the requesting session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPinState {
    /// Not pinned for the requesting session.
    #[default]
    None,
    /// Warm automatic affinity from a prior turn.
    Warm,
    /// Explicit operator pin (`/session pin` or `/rotateaccount`).
    Explicit,
}

impl SessionPinState {
    /// Returns `true` when this candidate holds either warm or explicit affinity for the session.
    #[must_use]
    pub const fn is_pinned(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` when this candidate holds an explicit `/session pin`.
    #[must_use]
    pub const fn is_explicit(self) -> bool {
        matches!(self, Self::Explicit)
    }
}

/// Fully scored account candidate used during selection and `dry_balance` ranking.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedAccountCandidate {
    /// Stored credential metadata.
    pub meta: StoredCredentialMeta,
    /// Whether this account currently has an active cooldown block.
    pub blocked: bool,
    /// Block expiry timestamp in Unix epoch milliseconds, if blocked.
    pub blocked_until_unix_ms: Option<u64>,
    /// Whether remaining quota is at or below `reserve_pct`.
    pub in_reserve: bool,
    /// Whether the short primary quota window is hot (`>= 85%`).
    pub hot_window: bool,
    /// Effective usage percentage, if measured.
    pub usage_pct: Option<f64>,
    /// Effective reserve percentage threshold from policy or global default.
    pub reserve_pct: f64,
    /// Health score in `[0.0, 1.0]`.
    pub health_score: f64,
    /// Configured routing priority (higher ranks earlier).
    pub priority: i32,
    /// Affinity state of this account for the requesting session.
    pub pin_state: SessionPinState,
}

/// Sort candidates deterministically by:
/// 1. Unblocked before blocked (blocked sorted by earliest recovery timestamp).
/// 2. Outside reserve before inside reserve (`remaining_pct <= reserve_pct`).
/// 3. Cool primary window before hot primary window (`>= 85%`).
/// 4. Higher `priority` first.
/// 5. Higher `health_score` first.
/// 6. Measured usage before unmeasured usage.
/// 7. Lower `usage_pct` (more remaining headroom) first.
/// 8. Deterministic tie-break by `CredentialId` ascending.
pub fn rank_candidates(candidates: &mut [RankedAccountCandidate]) {
    candidates.sort_by(compare_ranked_candidates);
}

fn compare_ranked_candidates(
    left: &RankedAccountCandidate,
    right: &RankedAccountCandidate,
) -> Ordering {
    // 1. Unblocked before blocked.
    if left.blocked != right.blocked {
        return if left.blocked {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if left.blocked && right.blocked {
        let left_until = left.blocked_until_unix_ms.unwrap_or(u64::MAX);
        let right_until = right.blocked_until_unix_ms.unwrap_or(u64::MAX);
        let by_recovery = left_until.cmp(&right_until);
        if by_recovery != Ordering::Equal {
            return by_recovery;
        }
    }

    // 2. Outside reserve before inside reserve.
    if left.in_reserve != right.in_reserve {
        return if left.in_reserve {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }

    // 3. Cool short window before hot short window.
    if left.hot_window != right.hot_window {
        return if left.hot_window {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }

    // 4. Higher configured priority first.
    let by_priority = right.priority.cmp(&left.priority);
    if by_priority != Ordering::Equal {
        return by_priority;
    }

    // 5. Higher health score first (strict total order on canonicalized finite health).
    let left_health = normalize_metric(left.health_score, 0.0, 1.0, 0.0);
    let right_health = normalize_metric(right.health_score, 0.0, 1.0, 0.0);
    let by_health = right_health.total_cmp(&left_health);
    if by_health != Ordering::Equal {
        return by_health;
    }

    // 6. Measured finite usage before unmeasured, then 7. Lower usage_pct first.
    let left_usage = left
        .usage_pct
        .filter(|usage| usage.is_finite())
        .map(|usage| normalize_metric(usage, 0.0, 100.0, 100.0));
    let right_usage = right
        .usage_pct
        .filter(|usage| usage.is_finite())
        .map(|usage| normalize_metric(usage, 0.0, 100.0, 100.0));
    match (left_usage, right_usage) {
        (Some(left_val), Some(right_val)) => {
            let by_usage = left_val.total_cmp(&right_val);
            if by_usage != Ordering::Equal {
                return by_usage;
            }
        }
        (Some(_), None) => return Ordering::Less,
        (None, Some(_)) => return Ordering::Greater,
        (None, None) => {}
    }

    // 8. Deterministic total order by durable CredentialId.
    left.meta.id.cmp(&right.meta.id)
}

/// Normalize a floating-point metric into `[min, max]`, canonicalizing `-0.0` to `+0.0` and mapping
/// non-finite values (`NaN`, `±inf`) deterministically to `fallback`.
pub(super) fn normalize_metric(value: f64, min: f64, max: f64, fallback: f64) -> f64 {
    if !value.is_finite() {
        return fallback;
    }
    let clamped = value.clamp(min, max);
    if clamped == 0.0 { 0.0 } else { clamped }
}

/// Options controlling read-only [`crate::AccountPoolManager::dry_balance`] preview.
#[derive(Debug, Clone, Default)]
pub struct DryBalanceOptions {
    /// Optional session ID to evaluate explicit/warm affinity without mutating it.
    pub session_id: Option<SessionId>,
    /// Optional model ID for model-scoped cooldown evaluation.
    pub model_id: Option<String>,
    /// Optional subagent account-pool filter to preview restricted routing.
    pub pool_filter: Option<AccountPoolFilter>,
    /// Optional override for default reserve percentage when an account has no policy row.
    pub default_reserve_pct: Option<f64>,
}

/// Explanation for why `dry_balance` selected a particular account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DryBalanceSelectionReason {
    /// Selected due to an active explicit `/session pin`.
    ExplicitSessionPin,
    /// Selected due to warm automatic session affinity (unblocked and not displaced by reserve).
    WarmSessionAffinity,
    /// Selected as the top-ranked usage/health/priority candidate.
    TopRankedCandidate,
    /// Every eligible account is currently blocked; earliest-recovering account is surfaced.
    AllBlockedEarliestRecovery,
    /// No eligible account exists (empty pool, disabled, or filtered out by subagent pool).
    NoEligibleAccounts,
}

/// Per-account preview entry returned in [`DryBalanceReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DryBalanceCandidate {
    /// Durable credential ID.
    pub credential_id: CredentialId,
    /// Typed account affinity tag.
    pub account_affinity: ProviderAccountAffinity,
    /// Non-secret account identity key.
    pub identity_key: AccountIdentityKey,
    /// Optional display label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 1-based rank among eligible candidates (`None` when filtered out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<usize>,
    /// Whether this account is currently under a cooldown block.
    pub blocked: bool,
    /// Cooldown expiry timestamp in Unix epoch milliseconds, if blocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_until_unix_ms: Option<u64>,
    /// Whether remaining quota is inside `reserve_pct`.
    pub in_reserve: bool,
    /// Effective usage percentage, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_pct: Option<f64>,
    /// Effective reserve percentage threshold.
    pub reserve_pct: f64,
    /// Account health score in `[0.0, 1.0]`.
    pub health_score: f64,
    /// Configured routing priority.
    pub priority: i32,
    /// Whether this account currently holds affinity for the queried session.
    pub pinned_for_session: bool,
    /// Non-empty reason when this account was excluded by policy or subagent pool filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered_out_reason: Option<String>,
    /// Estimated relative headroom share (`0.0..=100.0`) across unblocked eligible candidates.
    pub estimated_weight_pct: f64,
}

/// Read-only multi-account routing preview returned by [`crate::AccountPoolManager::dry_balance`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DryBalanceReport {
    /// Evaluated provider ID.
    pub provider: ProviderId,
    /// Evaluation timestamp in Unix epoch milliseconds.
    pub evaluated_at_unix_ms: u64,
    /// Account that would be selected right now without mutating any state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_account: Option<ProviderAccountAffinity>,
    /// Credential ID that would be selected right now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_credential_id: Option<CredentialId>,
    /// Reason for the previewed selection.
    pub selection_reason: DryBalanceSelectionReason,
    /// Ranked eligible candidates followed by any filtered-out accounts.
    pub candidates: Vec<DryBalanceCandidate>,
}

/// Compute proportional headroom weights (`0.0..=100.0`) across eligible unblocked candidates for
/// `dry_balance` preview reporting.
pub(super) fn compute_headroom_weights(ranked: &[RankedAccountCandidate]) -> Vec<f64> {
    let raw_scores: Vec<f64> = ranked
        .iter()
        .map(|candidate| {
            if candidate.blocked {
                return 0.0;
            }
            let remaining = candidate
                .usage_pct
                .filter(|used| used.is_finite())
                .map_or(50.0, |used| (100.0 - used.clamp(0.0, 100.0)).max(1.0));
            let reserve_factor = if candidate.in_reserve { 0.1 } else { 1.0 };
            let health_factor = normalize_metric(candidate.health_score, 0.0, 1.0, 0.0).max(0.05);
            remaining * reserve_factor * health_factor
        })
        .collect();

    let total: f64 = raw_scores.iter().sum();
    if total <= METRIC_EPSILON {
        return vec![0.0; ranked.len()];
    }
    raw_scores
        .into_iter()
        .map(|score| ((score / total) * 100.0 * 100.0).round() / 100.0)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::CredentialKind;

    fn make_candidate(
        id: u64,
        health_score: f64,
        usage_pct: Option<f64>,
    ) -> RankedAccountCandidate {
        let identity = AccountIdentityKey::new(format!("acct-{id}")).unwrap();
        let affinity = identity.to_affinity().unwrap();
        RankedAccountCandidate {
            meta: StoredCredentialMeta {
                id: CredentialId::new(id).unwrap(),
                row_uuid: format!("uuid-{id:08x}"),
                provider: ProviderId::anthropic(),
                kind: CredentialKind::OAuth,
                identity_key: identity,
                account_affinity: affinity,
                account_id: None,
                email: None,
                label: None,
                org_id: None,
                org_name: None,
                scopes: Vec::new(),
                expires_at_unix_ms: None,
                custom_header_names: Vec::new(),
                disabled_reason: None,
                created_at_unix_ms: 0,
                updated_at_unix_ms: 0,
            },
            blocked: false,
            blocked_until_unix_ms: None,
            in_reserve: false,
            hot_window: false,
            usage_pct,
            reserve_pct: DEFAULT_RESERVE_PCT,
            health_score,
            priority: 0,
            pin_state: SessionPinState::None,
        }
    }

    #[test]
    fn rank_candidates_implements_strict_total_order_for_close_and_non_finite_metrics() {
        let mut candidates = Vec::new();
        // Closely spaced finite usage_pct values (0.8e-6 apart) previously caused epsilon cycles.
        for index in 0..25_u32 {
            let usage = 10.0 + f64::from(index) * 0.8e-6;
            let health = 1.0 - f64::from(index) * 0.8e-6;
            candidates.push(make_candidate(u64::from(index) + 1, health, Some(usage)));
        }
        // Non-finite and signed-zero values must satisfy reflexivity, antisymmetry, and transitivity.
        candidates.push(make_candidate(100, f64::NAN, Some(f64::NAN)));
        candidates.push(make_candidate(101, f64::INFINITY, Some(f64::INFINITY)));
        candidates.push(make_candidate(
            102,
            f64::NEG_INFINITY,
            Some(f64::NEG_INFINITY),
        ));
        candidates.push(make_candidate(103, -0.0, Some(-0.0)));
        candidates.push(make_candidate(104, 0.0, Some(0.0)));
        candidates.push(make_candidate(105, 1.0, None));
        candidates.push(make_candidate(106, f64::NAN, Some(5.0)));
        candidates.push(make_candidate(107, 1.0, Some(f64::NAN)));

        for left in &candidates {
            assert_eq!(compare_ranked_candidates(left, left), Ordering::Equal);
            for right in &candidates {
                let forward = compare_ranked_candidates(left, right);
                let backward = compare_ranked_candidates(right, left);
                assert_eq!(forward, backward.reverse());
            }
        }
        for first in &candidates {
            for second in &candidates {
                if compare_ranked_candidates(first, second) == Ordering::Less {
                    for third in &candidates {
                        if compare_ranked_candidates(second, third) == Ordering::Less {
                            assert_eq!(compare_ranked_candidates(first, third), Ordering::Less);
                        }
                    }
                }
            }
        }

        // Reverse input and sort via driftsort (`slice::sort_by`) without panicking.
        candidates.reverse();
        rank_candidates(&mut candidates);
        for pair in candidates.windows(2) {
            assert_ne!(
                compare_ranked_candidates(&pair[0], &pair[1]),
                Ordering::Greater
            );
        }

        // Headroom weights stay finite even with NaN/inf fields.
        let weights = compute_headroom_weights(&candidates);
        assert_eq!(weights.len(), candidates.len());
        assert!(weights.iter().all(|weight| weight.is_finite()));
    }
}
