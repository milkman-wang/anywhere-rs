use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anywhere_core::models::Outbound;
use anywhere_core::networking::routing::{DomainRule, RouteTarget, RoutingEntry, RoutingTier};
use anywhere_core::settings::{
    SettingsSnapshot, Snapshot, SnapshotStore, owner_only, write_atomic,
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use tokio::sync::watch;

use crate::models::icon;
use crate::{
    ProxyChain, ProxyConfiguration, ProxyGroup, ProxySelection, Revision, RoutingRuleSet,
    Subscription, SubscriptionDocument, Timestamp, UpdateError, Uuid,
};

pub const MAX_RULE_COUNT: usize = 200_000;
const TOMBSTONE_LIFETIME: f64 = 30.0 * 24.0 * 3600.0;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleSet {
    pub id: Uuid,
    pub name: String,
    #[serde(default, deserialize_with = "skipping_invalid")]
    pub rules: Vec<DomainRule>,
    #[serde(rename = "subscriptionURL", skip_serializing_if = "Option::is_none")]
    pub subscription_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_light: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_dark: Option<Vec<u8>>,
    #[serde(flatten)]
    pub revision: Revision,
}

impl CustomRuleSet {
    pub fn apply_refresh(
        &mut self,
        parsed: RoutingRuleSet,
        now: Timestamp,
    ) -> Result<bool, UpdateError> {
        if self.revision.deleted_at.is_some() {
            return Err(UpdateError::NotFound);
        }
        if parsed.rules.len() > MAX_RULE_COUNT {
            return Err(UpdateError::TooManyRules);
        }
        if self.rules == parsed.rules
            && self.icon_light == parsed.icon_light
            && self.icon_dark == parsed.icon_dark
        {
            return Ok(false);
        }
        self.rules = parsed.rules;
        self.icon_light = parsed.icon_light;
        self.icon_dark = parsed.icon_dark;
        self.revision.touch(now);
        Ok(true)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Catalog {
    #[serde(deserialize_with = "settings")]
    pub settings: SettingsSnapshot,
    #[serde(deserialize_with = "skipping_invalid")]
    pub configurations: Vec<ProxyConfiguration>,
    #[serde(deserialize_with = "skipping_invalid")]
    pub chains: Vec<ProxyChain>,
    #[serde(deserialize_with = "skipping_invalid")]
    pub groups: Vec<ProxyGroup>,
    #[serde(deserialize_with = "skipping_invalid")]
    pub subscriptions: Vec<Subscription>,
    #[serde(deserialize_with = "skipping_invalid")]
    pub custom_rule_sets: Vec<CustomRuleSet>,
}

fn settings<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SettingsSnapshot, D::Error> {
    SettingsSnapshot::from_preferences(Deserialize::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}

struct Lenient<T>(Option<T>);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(Self(serde_json::from_value(value).ok()))
    }
}

fn skipping_invalid<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    let items = Vec::<Lenient<T>>::deserialize(deserializer)?;
    Ok(items.into_iter().filter_map(|item| item.0).collect())
}

impl Snapshot for Catalog {
    fn validate(&self) -> io::Result<()> {
        let mut ids = HashSet::new();
        let all = self
            .configurations
            .iter()
            .map(|p| p.id)
            .chain(self.chains.iter().map(|c| c.id))
            .chain(self.groups.iter().map(|g| g.id))
            .chain(self.subscriptions.iter().map(|s| s.id))
            .chain(self.custom_rule_sets.iter().map(|r| r.id));
        for id in all {
            if !ids.insert(id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate catalog ID",
                ));
            }
        }
        if self
            .custom_rule_sets
            .iter()
            .any(|r| r.rules.len() > MAX_RULE_COUNT)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rule set is too large",
            ));
        }
        Ok(())
    }
}

impl Catalog {
    pub fn save_chain(&mut self, mut chain: ProxyChain, now: Timestamp) {
        if let Some(old) = self.chains.iter_mut().find(|c| c.id == chain.id) {
            if old.revision.deleted_at.is_none()
                && old.name == chain.name
                && old.proxy_ids == chain.proxy_ids
            {
                return;
            }
            chain.revision = old.revision;
            chain.revision.touch(now);
            chain.revision.deleted_at = None;
            *old = chain;
        } else {
            chain.revision = Revision::new(now);
            self.chains.push(chain);
        }
    }

    pub fn save_group(&mut self, mut group: ProxyGroup, now: Timestamp) {
        let mut seen = HashSet::new();
        group.member_ids.retain(|id| seen.insert(*id));
        if let Some(old) = self.groups.iter_mut().find(|g| g.id == group.id) {
            if old.revision.deleted_at.is_none()
                && old.name == group.name
                && old.kind == group.kind
                && old.member_ids == group.member_ids
            {
                return;
            }
            group.revision = old.revision;
            group.revision.touch(now);
            group.revision.deleted_at = None;
            *old = group;
        } else {
            group.revision = Revision::new(now);
            self.groups.push(group);
        }
    }

    pub fn delete(&mut self, id: Uuid, now: Timestamp) -> bool {
        if let Some(config) = self
            .configurations
            .iter_mut()
            .find(|p| p.id == id && p.deleted_at.is_none())
        {
            redact(config, now);
        } else if let Some(chain) = self
            .chains
            .iter_mut()
            .find(|c| c.id == id && c.revision.deleted_at.is_none())
        {
            chain.proxy_ids.clear();
            chain.revision.deleted_at = Some(now);
        } else if let Some(group) = self
            .groups
            .iter_mut()
            .find(|g| g.id == id && g.revision.deleted_at.is_none())
        {
            group.member_ids.clear();
            group.revision.deleted_at = Some(now);
        } else if let Some(set) = self
            .custom_rule_sets
            .iter_mut()
            .find(|r| r.id == id && r.revision.deleted_at.is_none())
        {
            set.rules.clear();
            set.subscription_url = None;
            set.icon_light = None;
            set.icon_dark = None;
            set.revision.deleted_at = Some(now);
            self.settings.rule_set_assignments.remove(&id.to_string());
        } else {
            return self.delete_subscription(id, now);
        }
        true
    }

    pub fn refresh_subscription(
        &mut self,
        id: Uuid,
        document: SubscriptionDocument,
        now: Timestamp,
    ) -> Result<Vec<Uuid>, UpdateError> {
        let sub = self
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id && s.revision.deleted_at.is_none())
            .ok_or(UpdateError::NotFound)?;
        Ok(sub.merge(document, &mut self.configurations, now, true)?)
    }

    pub fn selection(&self) -> ProxySelection {
        ProxySelection::restore(
            self.settings.selected_configuration_id,
            self.settings.selected_chain_id,
            &self.configurations,
            &self.chains,
        )
    }

    pub fn revalidate_selection(&mut self) {
        let selection = self.selection();
        self.settings.selected_configuration_id = selection.configuration_id();
        self.settings.selected_chain_id = selection.chain_id();
    }

    pub fn import_standalone(
        &mut self,
        document: SubscriptionDocument,
        now: Timestamp,
    ) -> Vec<Uuid> {
        let mut positions: HashMap<_, _> = self
            .configurations
            .iter()
            .enumerate()
            .map(|(i, c)| (c.id, i))
            .collect();
        let mut ids = Vec::new();
        for mut next in document.into_file_configurations() {
            ids.push(next.id);
            next.subscription_id = None;
            if let Some(&index) = positions.get(&next.id) {
                let old = &self.configurations[index];
                if old.deleted_at.is_none()
                    && old.subscription_id.is_none()
                    && old.content_equals(&next)
                {
                    continue;
                }
                next.updated_at = now.latest(
                    old.updated_at
                        .latest(old.deleted_at.unwrap_or(Timestamp::DISTANT_PAST))
                        .adding(0.001),
                );
                self.configurations[index] = next;
            } else {
                next.updated_at = now;
                positions.insert(next.id, self.configurations.len());
                self.configurations.push(next);
            }
        }
        ids
    }

    pub fn import_rules(
        &mut self,
        parsed: RoutingRuleSet,
        fallback_name: &str,
        subscription_url: Option<String>,
        now: Timestamp,
    ) -> Result<Uuid, UpdateError> {
        if parsed.rules.len() > MAX_RULE_COUNT {
            return Err(UpdateError::TooManyRules);
        }
        let id = Uuid::random();
        if let Some(assignment) = parsed.routing.assignment_id() {
            self.settings
                .rule_set_assignments
                .insert(id.to_string(), assignment.into());
        }
        self.custom_rule_sets.push(CustomRuleSet {
            id,
            name: if parsed.name.is_empty() {
                fallback_name.into()
            } else {
                parsed.name
            },
            rules: parsed.rules,
            subscription_url,
            icon_light: parsed.icon_light,
            icon_dark: parsed.icon_dark,
            revision: Revision::new(now),
        });
        Ok(id)
    }

    pub fn routing_entries(&self) -> Vec<RoutingEntry> {
        self.custom_rule_sets
            .iter()
            .rev()
            .filter(|r| r.revision.deleted_at.is_none())
            .map(|set| {
                let action = match self
                    .settings
                    .rule_set_assignments
                    .get(&set.id.to_string())
                    .map(String::as_str)
                {
                    Some("DIRECT") => RouteTarget::Direct,
                    Some("REJECT") => RouteTarget::Reject,
                    Some("PROXY") => RouteTarget::DefaultProxy,
                    Some(id) => Uuid::parse(id).map_or(RouteTarget::Default, RouteTarget::Proxy),
                    None => RouteTarget::Default,
                };
                RoutingEntry::new(RoutingTier::User, action, &set.name, set.rules.clone())
            })
            .collect()
    }

    pub fn delete_subscription(&mut self, id: Uuid, now: Timestamp) -> bool {
        let Some(sub) = self
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id && s.revision.deleted_at.is_none())
        else {
            return false;
        };
        sub.url.clear();
        sub.metadata = Default::default();
        sub.last_update = None;
        sub.revision.deleted_at = Some(now);
        for config in self
            .configurations
            .iter_mut()
            .filter(|p| p.subscription_id == Some(id) && p.deleted_at.is_none())
        {
            redact(config, now);
        }
        true
    }

    pub fn collect_tombstones(&mut self, now: Timestamp) {
        let keep = |deleted: Option<Timestamp>| {
            deleted.is_none_or(|date| now.seconds_since(date) < TOMBSTONE_LIFETIME)
        };
        self.configurations.retain(|p| keep(p.deleted_at));
        self.chains.retain(|c| keep(c.revision.deleted_at));
        self.groups.retain(|g| keep(g.revision.deleted_at));
        self.subscriptions.retain(|s| keep(s.revision.deleted_at));
        self.custom_rule_sets
            .retain(|r| keep(r.revision.deleted_at));
    }

    pub fn import_android(directory: &Path, settings: SettingsSnapshot) -> io::Result<Self> {
        fn load<T: DeserializeOwned>(path: PathBuf) -> io::Result<Vec<T>> {
            match fs::read(path) {
                Ok(bytes) => serde_json::from_slice::<Vec<Lenient<T>>>(&bytes)
                    .map(|items| items.into_iter().filter_map(|item| item.0).collect())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(e),
            }
        }
        let mut catalog = Self {
            settings,
            configurations: load(directory.join("configurations.json"))?,
            chains: load(directory.join("chains.json"))?,
            groups: load(directory.join("groups.json"))?,
            subscriptions: load(directory.join("subscriptions.json"))?,
            custom_rule_sets: load(directory.join("customRuleSets.json"))?,
        };
        catalog.validate()?;
        catalog.revalidate_selection();
        Ok(catalog)
    }

    pub fn export_android(&self, directory: &Path) -> io::Result<()> {
        fn save(path: PathBuf, value: &impl Serialize) -> io::Result<()> {
            write_atomic(&path, &serde_json::to_vec(value).map_err(io::Error::other)?)
        }
        self.validate()?;
        save(directory.join("configurations.json"), &self.configurations)?;
        save(directory.join("chains.json"), &self.chains)?;
        save(directory.join("groups.json"), &self.groups)?;
        save(directory.join("subscriptions.json"), &self.subscriptions)?;
        save(
            directory.join("customRuleSets.json"),
            &self.custom_rule_sets,
        )?;
        save(
            directory.join("tunnel-settings.json"),
            &self.settings.tunnel_settings(),
        )
    }
}

pub(crate) fn redact(config: &mut ProxyConfiguration, now: Timestamp) {
    config.server_address.clear();
    config.server_port = 0;
    config.resolved_ip = None;
    config.subscription_id = None;
    config.chain = None;
    config.outbound = Outbound::Socks5(Default::default());
    config.deleted_at = Some(now);
}

pub fn lock_snapshot(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = owner_only(
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true),
    )
    .open(name)?;
    file.lock()?;
    Ok(file)
}

#[derive(Clone, Debug)]
pub struct DataStore(SnapshotStore<Catalog>);

impl DataStore {
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        SnapshotStore::open_with_lock(path, lock_snapshot).map(Self)
    }

    pub fn memory() -> Self {
        Self(SnapshotStore::memory(Catalog::default()))
    }

    pub fn snapshot(&self) -> Arc<Catalog> {
        self.0.snapshot()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<Catalog>> {
        self.0.subscribe()
    }

    pub fn reload(&self) -> io::Result<bool> {
        self.0.reload()
    }

    pub fn update<R>(
        &self,
        apply: impl FnOnce(&mut Catalog) -> Result<R, UpdateError>,
    ) -> Result<R, UpdateError> {
        self.0.try_update(|catalog| {
            let result = apply(catalog)?;
            catalog.revalidate_selection();
            Ok(result)
        })
    }
}
