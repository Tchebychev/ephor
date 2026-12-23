//! Bounded, cached document access and secret-free warning collection.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ephor_core::dependencies::url_host;

use crate::{Credential, Fetcher, ResolverSettings};

const MAX_REQUESTS: usize = 20_000;
pub(crate) const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
// A repository that keeps failing is not retried for every remaining artifact.
const MAX_HOST_FAILURES: u32 = 8;
const MAX_WARNINGS: usize = 200;
const LISTED_PER_GROUP: usize = 5;

#[derive(Clone)]
pub(crate) enum Document {
    Found(Arc<[u8]>),
    Missing,
    Failed(String),
}

pub(crate) struct Documents<'a> {
    fetcher: &'a dyn Fetcher,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    cache: HashMap<(String, Option<String>), Document>,
    requests: usize,
    failures: HashMap<String, u32>,
}

impl<'a> Documents<'a> {
    pub fn new(fetcher: &'a dyn Fetcher) -> Self {
        Self {
            fetcher,
            state: Mutex::default(),
        }
    }

    pub fn get(&self, url: &str, credential: Option<&Credential>) -> Document {
        let key = (url.to_string(), credential.map(|c| c.username.clone()));
        let host = url_host(url).unwrap_or_default();
        {
            let mut state = lock(&self.state);
            if let Some(document) = state.cache.get(&key) {
                return document.clone();
            }
            if state.requests >= MAX_REQUESTS {
                return Document::Failed("request limit reached".to_string());
            }
            if state.failures.get(&host).copied().unwrap_or(0) >= MAX_HOST_FAILURES {
                return Document::Failed(format!("{host} keeps failing, not retried"));
            }
            state.requests += 1;
        }
        let result = self.fetcher.get(url, credential);
        let mut state = lock(&self.state);
        let document = match result {
            Ok(Some(bytes)) if bytes.len() > MAX_DOCUMENT_BYTES => {
                Document::Failed("document too large".to_string())
            }
            Ok(Some(bytes)) => {
                state.failures.remove(&host);
                Document::Found(bytes.into())
            }
            Ok(None) => {
                state.failures.remove(&host);
                Document::Missing
            }
            Err(error) => {
                *state.failures.entry(host).or_default() += 1;
                Document::Failed(error.0)
            }
        };
        state.cache.insert(key, document.clone());
        document
    }
}

pub(crate) struct Warnings {
    state: Mutex<WarningState>,
    secrets: Vec<String>,
}

#[derive(Default)]
struct WarningState {
    messages: Vec<String>,
    seen: BTreeSet<String>,
    dropped: usize,
    /// Similar findings reported together, by heading.
    groups: BTreeMap<String, BTreeSet<String>>,
}

impl Warnings {
    pub fn new(settings: &ResolverSettings) -> Self {
        let maven = settings.maven.iter().flat_map(|maven| {
            maven
                .repositories
                .iter()
                .filter_map(|repository| repository.credential.as_ref())
                .chain(
                    maven
                        .mirrors
                        .iter()
                        .filter_map(|mirror| mirror.credential.as_ref()),
                )
                .chain(maven.servers.values())
        });
        let go = settings
            .go
            .iter()
            .flat_map(|go| &go.proxies)
            .filter_map(|proxy| proxy.credential.as_ref());
        let secrets = maven
            .chain(go)
            .map(|credential| credential.password.clone())
            .filter(|password| password.len() >= 3)
            .collect();
        Self {
            state: Mutex::default(),
            secrets,
        }
    }

    /// Removes configured passwords from a message.
    pub fn scrub(&self, mut message: String) -> String {
        for secret in &self.secrets {
            if message.contains(secret.as_str()) {
                message = message.replace(secret.as_str(), "<redacted>");
            }
        }
        message
    }

    pub fn push(&self, message: String) {
        let message = self.scrub(message);
        let mut state = lock(&self.state);
        if state.seen.contains(&message) {
            return;
        }
        if state.messages.len() >= MAX_WARNINGS {
            state.dropped += 1;
            return;
        }
        state.seen.insert(message.clone());
        state.messages.push(message);
    }

    /// Records `item` under `heading`; [`Self::take`] emits one line per heading.
    pub fn group(&self, heading: String, item: String) {
        let item = self.scrub(item);
        lock(&self.state)
            .groups
            .entry(heading)
            .or_default()
            .insert(item);
    }

    pub fn take(&self) -> Vec<String> {
        let mut state = lock(&self.state);
        let mut messages = std::mem::take(&mut state.messages);
        for (heading, items) in std::mem::take(&mut state.groups) {
            let mut line = format!(
                "{heading}: {}",
                items
                    .iter()
                    .take(LISTED_PER_GROUP)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if items.len() > LISTED_PER_GROUP {
                let _ = write!(line, " and {} more", items.len() - LISTED_PER_GROUP);
            }
            messages.push(line);
        }
        if state.dropped > 0 {
            messages.push(format!("{} further warnings omitted", state.dropped));
        }
        messages
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
