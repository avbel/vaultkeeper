//! Breach lookups for the password report: Pwned Passwords range requests, deduplicated by
//! prefix, in random order and a few at a time, with the counts cached until the vault locks.
//!
//! The check is all or nothing: the first failed request, the deadline or a stop (lock, cancel)
//! ends it, and requests not yet sent are never sent.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rand::seq::SliceRandom;
use tokio::{sync::Semaphore, task::JoinSet};
use vk_api::PwnedClient;

use crate::report::Scored;

/// Few enough to stay polite to the service, enough to finish a large vault in seconds.
const CONCURRENT_REQUESTS: usize = 4;
/// How soon a lock or a cancel is noticed while every request in flight waits on the network.
const STOP_POLL: Duration = Duration::from_millis(50);

pub(super) type CacheKey = (Arc<str>, String);
pub(super) type StopCheck = Arc<dyn Fn() -> bool + Send + Sync>;

pub(super) struct Exposure {
    /// Breach count per item id; an item whose password is in no breach has 0.
    pub counts: HashMap<Arc<str>, u32>,
    /// Counts learned over the network now, for the cache.
    pub fresh: HashMap<CacheKey, u32>,
    /// False when the check ended early: the items not looked up have no entry in `counts`.
    pub complete: bool,
}

struct Pending<'a> {
    counts: HashMap<Arc<str>, u32>,
    by_prefix: HashMap<String, Vec<&'a Scored>>,
}

type RangeReply = (String, Option<vk_api::Result<HashMap<String, u32>>>);

/// `cached` maps (item id, revision date) to a count learned earlier in this unlock; `stop`
/// turns true once the result is no longer wanted.
pub(super) async fn lookup(
    client: &PwnedClient,
    scored: &[Scored],
    cached: &HashMap<CacheKey, u32>,
    deadline: Duration,
    stop: StopCheck,
) -> Exposure {
    let Pending {
        mut counts,
        by_prefix,
    } = split_cached(scored, cached);
    let halt = Arc::new(AtomicBool::new(false));
    let mut requests = spawn_requests(client, &by_prefix, &halt, &stop);
    let mut fresh = HashMap::new();
    let mut complete = true;
    let expiry = tokio::time::sleep(deadline);
    tokio::pin!(expiry);
    let mut poll = tokio::time::interval(STOP_POLL);
    loop {
        tokio::select! {
            joined = requests.join_next() => {
                let Some(joined) = joined else {
                    break;
                };
                match joined {
                    Ok((prefix, Some(Ok(range)))) => {
                        record(&by_prefix, &prefix, &range, &mut counts, &mut fresh);
                    }
                    Ok((_, Some(Err(error)))) => {
                        tracing::warn!(%error, "a breach lookup failed; the check stops");
                        complete = false;
                        break;
                    }
                    Ok((_, None)) | Err(_) => {
                        complete = false;
                        break;
                    }
                }
            }
            () = &mut expiry => {
                tracing::warn!("the breach check ran out of time");
                complete = false;
                break;
            }
            _ = poll.tick() => {
                if stop() {
                    complete = false;
                    break;
                }
            }
        }
    }
    halt.store(true, Ordering::SeqCst);
    requests.abort_all();
    Exposure {
        counts,
        fresh,
        complete,
    }
}

fn split_cached<'a>(scored: &'a [Scored], cached: &HashMap<CacheKey, u32>) -> Pending<'a> {
    let mut counts = HashMap::new();
    let mut by_prefix: HashMap<String, Vec<&Scored>> = HashMap::new();
    for item in scored {
        match cached.get(&(Arc::clone(&item.id), item.revision_date.clone())) {
            Some(count) => {
                counts.insert(Arc::clone(&item.id), *count);
            }
            None => by_prefix.entry(item.prefix()).or_default().push(item),
        }
    }
    Pending { counts, by_prefix }
}

/// A request checks `halt` and `stop` after it gets its turn and right before it is sent, so
/// nothing goes out once the check has ended. A failure sets `halt` before its turn is released.
fn spawn_requests(
    client: &PwnedClient,
    by_prefix: &HashMap<String, Vec<&Scored>>,
    halt: &Arc<AtomicBool>,
    stop: &StopCheck,
) -> JoinSet<RangeReply> {
    let mut prefixes: Vec<String> = by_prefix.keys().cloned().collect();
    prefixes.shuffle(&mut rand::rng());
    let permits = Arc::new(Semaphore::new(CONCURRENT_REQUESTS));
    let mut requests = JoinSet::new();
    for prefix in prefixes {
        let client = client.clone();
        let permits = Arc::clone(&permits);
        let halt = Arc::clone(halt);
        let stop = Arc::clone(stop);
        requests.spawn(async move {
            let Ok(_permit) = permits.acquire_owned().await else {
                return (prefix, None);
            };
            if halt.load(Ordering::SeqCst) || stop() {
                return (prefix, None);
            }
            let range = client.range(&prefix).await;
            if range.is_err() {
                halt.store(true, Ordering::SeqCst);
            }
            (prefix, Some(range))
        });
    }
    requests
}

fn record(
    by_prefix: &HashMap<String, Vec<&Scored>>,
    prefix: &str,
    range: &HashMap<String, u32>,
    counts: &mut HashMap<Arc<str>, u32>,
    fresh: &mut HashMap<CacheKey, u32>,
) {
    for item in by_prefix.get(prefix).map(Vec::as_slice).unwrap_or_default() {
        let count = range.get(item.suffix().as_str()).copied().unwrap_or(0);
        counts.insert(Arc::clone(&item.id), count);
        fresh.insert((Arc::clone(&item.id), item.revision_date.clone()), count);
    }
}
