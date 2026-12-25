//! Strictly attenuating per-subagent account-pool filters (`task.agentAccountPools`, `[P0-04]`).
//!
//! Enforces RFC-0001 §4.3 non-amplification (`G_child ⊆ G_parent`): when a parent session spawns
//! a subagent with its own pool configuration, [`AccountPoolFilter::attenuate`] computes the
//! strict set intersection per provider so a child can NEVER widen its parent's allowed account
//! set or escape into unrestricted credentials.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    error::AuthError,
    types::{AccountIdentityKey, ProviderId},
};

/// Maximum number of configured agents in [`AgentAccountPools`] (`CS-37`).
pub const MAX_AGENT_POOL_ENTRIES: usize = 256;

/// Maximum number of providers per agent pool filter (`CS-37`).
pub const MAX_PROVIDERS_PER_AGENT_POOL: usize = 64;

/// Maximum number of account identity keys per provider allow-list (`CS-37`).
pub const MAX_ACCOUNTS_PER_PROVIDER_POOL: usize = 256;

/// Strictly attenuating per-provider account allow-list active for a session or subagent.
///
/// - Providers ABSENT from `allowed_by_provider` are unrestricted.
/// - Providers PRESENT in `allowed_by_provider` are restricted strictly to the listed
///   [`AccountIdentityKey`] values; an empty set permits NO accounts (fail closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AccountPoolFilter {
    allowed_by_provider: BTreeMap<ProviderId, BTreeSet<AccountIdentityKey>>,
}

impl AccountPoolFilter {
    /// Construct an unrestricted filter allowing all accounts for every provider.
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self {
            allowed_by_provider: BTreeMap::new(),
        }
    }

    /// Construct a filter restricting `provider` to `allowed_accounts`.
    pub fn for_provider(
        provider: ProviderId,
        allowed_accounts: impl IntoIterator<Item = AccountIdentityKey>,
    ) -> Result<Self, AuthError> {
        let mut filter = Self::unrestricted();
        filter.insert_provider_restriction(provider, allowed_accounts)?;
        Ok(filter)
    }

    /// Add or replace the allow-list for a single provider (validated against hard bounds).
    pub fn insert_provider_restriction(
        &mut self,
        provider: ProviderId,
        allowed_accounts: impl IntoIterator<Item = AccountIdentityKey>,
    ) -> Result<(), AuthError> {
        if self.allowed_by_provider.len() >= MAX_PROVIDERS_PER_AGENT_POOL
            && !self.allowed_by_provider.contains_key(&provider)
        {
            return Err(AuthError::InvalidPolicy(format!(
                "account pool filter exceeds max {MAX_PROVIDERS_PER_AGENT_POOL} providers"
            )));
        }
        let mut set = BTreeSet::new();
        for key in allowed_accounts {
            if set.len() >= MAX_ACCOUNTS_PER_PROVIDER_POOL && !set.contains(&key) {
                return Err(AuthError::InvalidPolicy(format!(
                    "provider `{provider}` allow-list exceeds max {MAX_ACCOUNTS_PER_PROVIDER_POOL} accounts"
                )));
            }
            set.insert(key);
        }
        self.allowed_by_provider.insert(provider, set);
        Ok(())
    }

    /// Returns `true` when `provider` has an explicit restriction installed.
    #[must_use]
    pub fn is_restricted(&self, provider: &ProviderId) -> bool {
        self.allowed_by_provider.contains_key(provider)
    }

    /// Returns `true` when `identity_key` is permitted for `provider` under this filter.
    #[must_use]
    pub fn allows(&self, provider: &ProviderId, identity_key: &AccountIdentityKey) -> bool {
        self.allowed_by_provider
            .get(provider)
            .is_none_or(|allowed| allowed.contains(identity_key))
    }

    /// Return the explicit allow-list for `provider`, or `None` when unrestricted.
    #[must_use]
    pub fn allowed_accounts(&self, provider: &ProviderId) -> Option<&BTreeSet<AccountIdentityKey>> {
        self.allowed_by_provider.get(provider)
    }

    /// Strictly attenuate `self` (parent scope) with `child` (subagent scope).
    ///
    /// Guarantees non-amplification (`G_result ⊆ G_parent` AND `G_result ⊆ G_child`):
    /// - If both parent and child restrict `provider`, the result is their set intersection.
    /// - If only parent restricts `provider`, parent's restriction is inherited verbatim.
    /// - If only child restricts `provider`, child's restriction is applied.
    /// - Disjoint sets yield an empty allow-list (`∅`), failing closed rather than widening.
    #[must_use]
    pub fn attenuate(&self, child: &Self) -> Self {
        let mut combined = self.allowed_by_provider.clone();
        for (provider, child_allowed) in &child.allowed_by_provider {
            match combined.get_mut(provider) {
                Some(parent_allowed) => {
                    parent_allowed.retain(|key| child_allowed.contains(key));
                }
                None => {
                    combined.insert(provider.clone(), child_allowed.clone());
                }
            }
        }
        Self {
            allowed_by_provider: combined,
        }
    }

    /// Verify whether `self` is a strict attenuation (subset) of `parent` across every provider.
    #[must_use]
    pub fn is_attenuation_of(&self, parent: &Self) -> bool {
        for (provider, parent_allowed) in &parent.allowed_by_provider {
            let Some(child_allowed) = self.allowed_by_provider.get(provider) else {
                // Parent restricted this provider, but child dropped the restriction!
                return false;
            };
            if !child_allowed.is_subset(parent_allowed) {
                return false;
            }
        }
        true
    }
}

impl<'de> Deserialize<'de> for AccountPoolFilter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw: BTreeMap<String, Vec<String>> = BTreeMap::deserialize(deserializer)?;
        let mut filter = Self::unrestricted();
        for (provider_raw, keys_raw) in raw {
            let provider = ProviderId::new(provider_raw).map_err(serde::de::Error::custom)?;
            // Two spellings of one provider would otherwise replace each other's allow-list.
            if filter.is_restricted(&provider) {
                return Err(serde::de::Error::custom(format!(
                    "provider `{provider}` is listed more than once in an account pool"
                )));
            }

            let mut keys = Vec::with_capacity(keys_raw.len().min(MAX_ACCOUNTS_PER_PROVIDER_POOL));
            for key_raw in keys_raw {
                keys.push(AccountIdentityKey::new(key_raw).map_err(serde::de::Error::custom)?);
            }
            filter
                .insert_provider_restriction(provider, keys)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(filter)
    }
}

/// Validated `task.agentAccountPools` configuration mapping exact subagent names to their
/// [`AccountPoolFilter`]s.
///
/// Fails closed on malformed agent names, provider IDs, or identity keys so misconfiguration can
/// never silently widen a restricted subagent to all accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AgentAccountPools {
    pools: BTreeMap<String, AccountPoolFilter>,
}

impl AgentAccountPools {
    /// Construct an empty [`AgentAccountPools`] map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pools: BTreeMap::new(),
        }
    }

    /// Validate and insert an [`AccountPoolFilter`] for `agent_name`.
    pub fn set_agent_pool(
        &mut self,
        agent_name: impl Into<String>,
        filter: AccountPoolFilter,
    ) -> Result<(), AuthError> {
        let name = validate_agent_name(&agent_name.into())?;
        if self.pools.len() >= MAX_AGENT_POOL_ENTRIES && !self.pools.contains_key(&name) {
            return Err(AuthError::InvalidPolicy(format!(
                "task.agentAccountPools exceeds max {MAX_AGENT_POOL_ENTRIES} agent entries"
            )));
        }
        self.pools.insert(name, filter);
        Ok(())
    }

    /// Return the configured [`AccountPoolFilter`] for `agent_name`, or
    /// [`AccountPoolFilter::unrestricted`] if no pool is configured for that agent.
    #[must_use]
    pub fn filter_for_agent(&self, agent_name: &str) -> AccountPoolFilter {
        self.pools
            .get(agent_name)
            .cloned()
            .unwrap_or_else(AccountPoolFilter::unrestricted)
    }

    /// Compute the effective strictly attenuated filter for a child subagent spawned under
    /// `parent_filter`.
    #[must_use]
    pub fn effective_subagent_filter(
        &self,
        parent_filter: &AccountPoolFilter,
        agent_name: &str,
    ) -> AccountPoolFilter {
        let agent_filter = self.filter_for_agent(agent_name);
        parent_filter.attenuate(&agent_filter)
    }
}

impl<'de> Deserialize<'de> for AgentAccountPools {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw: BTreeMap<String, Option<AccountPoolFilter>> = BTreeMap::deserialize(deserializer)?;
        if raw.len() > MAX_AGENT_POOL_ENTRIES {
            return Err(serde::de::Error::custom(format!(
                "task.agentAccountPools exceeds max {MAX_AGENT_POOL_ENTRIES} agent entries"
            )));
        }
        let mut result = Self::new();
        for (agent_name, maybe_filter) in raw {
            match maybe_filter {
                Some(filter) => {
                    result
                        .set_agent_pool(agent_name, filter)
                        .map_err(serde::de::Error::custom)?;
                }
                None => {
                    validate_agent_name(&agent_name).map_err(serde::de::Error::custom)?;
                }
            }
        }
        Ok(result)
    }
}

fn validate_agent_name(raw: &str) -> Result<String, AuthError> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(AuthError::InvalidPolicy(
            "task.agentAccountPools agent name must be 1..=128 bytes".to_owned(),
        ));
    }
    if raw.trim() != raw || raw.bytes().any(|byte| byte == 0 || byte.is_ascii_control()) {
        return Err(AuthError::InvalidPolicy(format!(
            "invalid agent name `{raw}` in task.agentAccountPools"
        )));
    }
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subagent_pool_attenuation_strictly_intersects_and_never_widens() {
        let anthropic = ProviderId::anthropic();
        let openai = ProviderId::openai_codex();
        let acct_a = AccountIdentityKey::new("email:a@example.com|org:1").unwrap();
        let acct_b = AccountIdentityKey::new("email:b@example.com|org:2").unwrap();
        let acct_c = AccountIdentityKey::new("email:c@example.com|org:3").unwrap();

        let parent =
            AccountPoolFilter::for_provider(anthropic.clone(), [acct_a.clone(), acct_b.clone()])
                .unwrap();

        // Child asks for {B, C} on anthropic and {C} on openai -> result must be {B} on anthropic, {C} on openai.
        let mut child = AccountPoolFilter::unrestricted();
        child
            .insert_provider_restriction(anthropic.clone(), [acct_b.clone(), acct_c.clone()])
            .unwrap();
        child
            .insert_provider_restriction(openai.clone(), [acct_c.clone()])
            .unwrap();

        let effective = parent.attenuate(&child);
        assert!(effective.is_attenuation_of(&parent));
        assert!(effective.is_attenuation_of(&child));
        assert!(!effective.allows(&anthropic, &acct_a));
        assert!(effective.allows(&anthropic, &acct_b));
        assert!(!effective.allows(&anthropic, &acct_c));
        assert!(effective.allows(&openai, &acct_c));
        assert!(!effective.allows(&openai, &acct_a));

        // Unrestricted child inherits parent restriction verbatim.
        let inherited = parent.attenuate(&AccountPoolFilter::unrestricted());
        assert!(inherited.is_attenuation_of(&parent));
        assert!(inherited.allows(&anthropic, &acct_a));
        assert!(!inherited.allows(&anthropic, &acct_c));

        // Disjoint child fails closed with an empty allow-list.
        let disjoint_child =
            AccountPoolFilter::for_provider(anthropic.clone(), [acct_c.clone()]).unwrap();
        let closed = parent.attenuate(&disjoint_child);
        assert!(closed.is_attenuation_of(&parent));
        assert!(closed.is_restricted(&anthropic));
        assert!(!closed.allows(&anthropic, &acct_a));
        assert!(!closed.allows(&anthropic, &acct_b));
        assert!(!closed.allows(&anthropic, &acct_c));
    }

    #[test]
    fn agent_account_pools_deserialization_rejects_whitespace_and_empty_keys() {
        let valid: AgentAccountPools = serde_json::from_str(
            r#"{"reviewer":{"anthropic":["email:a@example.com|org:1"]},"unrestricted_agent":null}"#,
        )
        .unwrap();
        assert!(
            valid
                .filter_for_agent("reviewer")
                .is_restricted(&ProviderId::anthropic())
        );
        assert!(
            !valid
                .filter_for_agent("unrestricted_agent")
                .is_restricted(&ProviderId::anthropic())
        );

        let invalid = r#"{"reviewer":{"anthropic":["  padded@example.com  "]}}"#;
        assert!(serde_json::from_str::<AgentAccountPools>(invalid).is_err());
    }

    #[test]
    fn pool_filter_rejects_two_spellings_of_one_provider() {
        let duplicated =
            r#"{"Anthropic":["email:a@example.com"],"anthropic":["email:b@example.com"]}"#;

        assert!(serde_json::from_str::<AccountPoolFilter>(duplicated).is_err());
    }

    #[test]
    fn pool_filter_and_agent_pools_round_trip_through_flat_json() {
        let anthropic = ProviderId::anthropic();
        let openai = ProviderId::openai_codex();
        let acct_a = AccountIdentityKey::new("email:a@example.com|org:1").unwrap();
        let acct_b = AccountIdentityKey::new("email:b@example.com|org:2").unwrap();

        let mut filter =
            AccountPoolFilter::for_provider(anthropic.clone(), [acct_a.clone()]).unwrap();
        filter
            .insert_provider_restriction(openai.clone(), [])
            .unwrap();

        let filter_json = serde_json::to_string(&filter).unwrap();
        assert_eq!(
            filter_json,
            r#"{"anthropic":["email:a@example.com|org:1"],"openai-codex":[]}"#
        );
        let decoded_filter: AccountPoolFilter = serde_json::from_str(&filter_json).unwrap();
        assert_eq!(decoded_filter, filter);
        assert!(decoded_filter.is_restricted(&openai));
        assert!(!decoded_filter.allows(&openai, &acct_b));

        let mut pools = AgentAccountPools::new();
        pools.set_agent_pool("reviewer", filter.clone()).unwrap();
        let pools_json = serde_json::to_string(&pools).unwrap();
        assert_eq!(
            pools_json,
            r#"{"reviewer":{"anthropic":["email:a@example.com|org:1"],"openai-codex":[]}}"#
        );
        let decoded_pools: AgentAccountPools = serde_json::from_str(&pools_json).unwrap();
        assert_eq!(decoded_pools, pools);

        // Null entries still validate agent_name fail-closed.
        for bad_null in [
            r#"{"":null}"#,
            r#"{" padded ":null}"#,
            "{\"ctrl\\nname\":null}",
        ] {
            assert!(
                serde_json::from_str::<AgentAccountPools>(bad_null).is_err(),
                "expected invalid null entry {bad_null} to fail closed"
            );
        }
    }
}
