//! The requestor's table of admitted data endpoints, keyed by iroh endpoint
//! ID. Shared by the net thread (admit) and the p2p runtime (stream gate,
//! broadcast filter, sweeper): a std mutex, never held across an await.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use golem_p2p::iroh::EndpointId;
use golem_p2p::NodeId;

/// Endpoints admitted per activity; the oldest is evicted beyond that (an
/// ExeUnit that restarted its endpoint offers again).
pub const MAX_PER_ACTIVITY: usize = 4;
pub const MAX_ADMISSIONS: usize = 1024;
/// An admission without any connection from its endpoint for this long
/// expires. Stage 1 has no revoke, so this is what ends most admissions.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Hard cap of a file admission, whatever the caller asked for.
pub const MAX_ADMISSION: Duration = Duration::from_secs(24 * 3600);
/// Cap of an ExeUnit endpoint's admission. Not meant to end it: that is
/// the activity's destroy (revoke), or [`IDLE_TIMEOUT`] without a
/// connection once the ExeUnit is gone.
pub const MAX_EXEUNIT_ADMISSION: Duration = Duration::from_secs(365 * 24 * 3600);
/// Data streams served at once, per endpoint and in total. Far below
/// golem-p2p's 256 incoming streams per connection.
pub const STREAMS_PER_ENDPOINT: usize = 16;
pub const STREAMS_TOTAL: usize = 128;

/// What an admitted endpoint may do. Exactly one per admission: the stream
/// gate checks the stream against it, so an endpoint admitted for calls
/// never gets file streams and the reverse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdmissionKind {
    /// Stage 1: the ExeUnit dials and opens data streams (gftp).
    #[default]
    Files,
    /// The ExeUnit's own endpoint: we dial it and send calls; it opens
    /// nothing.
    ExeUnit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub kind: AdmissionKind,
    pub activity_id: String,
    pub requestor: NodeId,
    pub provider: NodeId,
    /// `E`, the only identity the endpoint's record may list.
    pub subject: NodeId,
    pub endpoint: EndpointId,
    pub until: SystemTime,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdmitError {
    #[error("too many admitted data endpoints")]
    Full,
    #[error("admission already expired")]
    Expired,
    #[error("endpoint already admitted for another kind of use")]
    Kind,
}

struct Entry {
    admission: Arc<Admission>,
    admitted: Instant,
    deadline: Instant,
    last_seen: Instant,
    streams: Arc<Semaphore>,
}

/// An admission as found by the stream gate.
#[derive(Clone)]
pub struct AdmissionRef {
    pub admission: Arc<Admission>,
    streams: Arc<Semaphore>,
    total: Arc<Semaphore>,
}

/// Held while a data stream is served.
pub struct StreamPermit {
    _endpoint: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

impl AdmissionRef {
    /// `None` when the endpoint or the node is at its stream cap.
    pub fn try_stream(&self) -> Option<StreamPermit> {
        let endpoint = self.streams.clone().try_acquire_owned().ok()?;
        let total = self.total.clone().try_acquire_owned().ok()?;
        Some(StreamPermit {
            _endpoint: endpoint,
            _total: total,
        })
    }
}

pub struct Admissions {
    inner: Mutex<HashMap<EndpointId, Entry>>,
    total_streams: Arc<Semaphore>,
}

impl Default for Admissions {
    fn default() -> Self {
        Admissions {
            inner: Mutex::new(HashMap::new()),
            total_streams: Arc::new(Semaphore::new(STREAMS_TOTAL)),
        }
    }
}

impl Admissions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<EndpointId, Entry>> {
        // Every critical section leaves the map consistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits `a.endpoint` until `a.until` (capped at 24 h for files). A
    /// known endpoint is updated and keeps its streams; it cannot change its
    /// kind. Returns the endpoints evicted to make room, whose connections
    /// the caller closes.
    pub fn admit(
        &self,
        mut a: Admission,
        now: SystemTime,
        mono: Instant,
    ) -> Result<(Arc<Admission>, Vec<EndpointId>), AdmitError> {
        let cap = match a.kind {
            AdmissionKind::Files => MAX_ADMISSION,
            AdmissionKind::ExeUnit => MAX_EXEUNIT_ADMISSION,
        };
        let lifetime = match a.until.duration_since(now) {
            Ok(d) if !d.is_zero() => d.min(cap),
            _ => return Err(AdmitError::Expired),
        };
        a.until = now + lifetime;
        let deadline = mono + lifetime;

        let mut map = self.lock();
        if map
            .get(&a.endpoint)
            .is_some_and(|e| e.admission.kind != a.kind)
        {
            return Err(AdmitError::Kind);
        }
        let mut evicted = Vec::new();
        if !map.contains_key(&a.endpoint) {
            let mut same: Vec<(Instant, EndpointId)> = map
                .iter()
                .filter(|(_, e)| e.admission.activity_id == a.activity_id)
                .map(|(ep, e)| (e.admitted, *ep))
                .collect();
            if same.len() >= MAX_PER_ACTIVITY {
                same.sort();
                for (_, ep) in &same[..=same.len() - MAX_PER_ACTIVITY] {
                    map.remove(ep);
                    evicted.push(*ep);
                }
            }
            if map.len() >= MAX_ADMISSIONS {
                map.retain(|ep, e| {
                    let live = e.deadline > mono && mono.duration_since(e.last_seen) < IDLE_TIMEOUT;
                    if !live {
                        evicted.push(*ep);
                    }
                    live
                });
                if map.len() >= MAX_ADMISSIONS {
                    return Err(AdmitError::Full);
                }
            }
        }
        let admission = Arc::new(a);
        let endpoint = admission.endpoint;
        let streams = map
            .get(&endpoint)
            .map(|e| e.streams.clone())
            .unwrap_or_else(|| Arc::new(Semaphore::new(STREAMS_PER_ENDPOINT)));
        map.insert(
            endpoint,
            Entry {
                admission: admission.clone(),
                admitted: mono,
                deadline,
                last_seen: mono,
                streams,
            },
        );
        Ok((admission, evicted))
    }

    /// A live admission of `ep`. Marks it as seen.
    pub fn get(&self, ep: &EndpointId, mono: Instant) -> Option<AdmissionRef> {
        let mut map = self.lock();
        let e = map.get_mut(ep)?;
        if e.deadline <= mono {
            return None;
        }
        e.last_seen = mono;
        Some(AdmissionRef {
            admission: e.admission.clone(),
            streams: e.streams.clone(),
            total: self.total_streams.clone(),
        })
    }

    /// Whether `ep` is in the table, live or not yet swept. Such endpoints
    /// get no GSB service and no broadcasts.
    pub fn is_data_peer(&self, ep: &EndpointId) -> bool {
        self.lock().contains_key(ep)
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Marks endpoints that have a connection now as seen.
    pub fn mark_connected(&self, eps: impl IntoIterator<Item = EndpointId>, mono: Instant) {
        let mut map = self.lock();
        for ep in eps {
            if let Some(e) = map.get_mut(&ep) {
                e.last_seen = mono;
            }
        }
    }

    /// Drops the admissions of an activity.
    pub fn revoke_activity(&self, activity_id: &str) -> Vec<EndpointId> {
        let mut removed = Vec::new();
        self.lock().retain(|ep, e| {
            let keep = e.admission.activity_id != activity_id;
            if !keep {
                removed.push(*ep);
            }
            keep
        });
        removed
    }

    /// Drops one admission, for an endpoint that broke its rules.
    pub fn remove(&self, ep: &EndpointId) -> bool {
        self.lock().remove(ep).is_some()
    }

    /// Drops expired admissions and those idle for [`IDLE_TIMEOUT`].
    pub fn sweep(&self, mono: Instant) -> Vec<EndpointId> {
        let mut removed = Vec::new();
        self.lock().retain(|ep, e| {
            let keep = e.deadline > mono && mono.duration_since(e.last_seen) < IDLE_TIMEOUT;
            if !keep {
                removed.push(*ep);
            }
            keep
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use golem_p2p::iroh::SecretKey;

    fn endpoint() -> EndpointId {
        SecretKey::generate().public()
    }

    fn admission(activity: &str, ep: EndpointId, until: SystemTime) -> Admission {
        Admission {
            kind: AdmissionKind::Files,
            activity_id: activity.into(),
            requestor: NodeId::from_bytes([1; 20]),
            provider: NodeId::from_bytes([2; 20]),
            subject: NodeId::from_bytes([3; 20]),
            endpoint: ep,
            until,
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn lookup_by_endpoint() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let (a, b) = (endpoint(), endpoint());
        t.admit(admission("x", a, now + HOUR), now, mono).unwrap();
        assert_eq!(t.get(&a, mono).unwrap().admission.activity_id, "x");
        assert!(t.get(&b, mono).is_none());
        assert!(t.is_data_peer(&a));
        assert!(!t.is_data_peer(&b));
        assert_eq!(
            t.admit(admission("x", b, now), now, mono),
            Err(AdmitError::Expired)
        );
    }

    #[test]
    fn per_activity_cap_evicts_oldest() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let eps: Vec<_> = (0..MAX_PER_ACTIVITY + 2).map(|_| endpoint()).collect();
        for (i, ep) in eps.iter().enumerate() {
            let at = mono + Duration::from_secs(i as u64);
            let (_, evicted) = t.admit(admission("x", *ep, now + HOUR), now, at).unwrap();
            if i < MAX_PER_ACTIVITY {
                assert!(evicted.is_empty());
            } else {
                assert_eq!(evicted, vec![eps[i - MAX_PER_ACTIVITY]]);
            }
        }
        assert_eq!(t.len(), MAX_PER_ACTIVITY);
        assert!(!t.is_data_peer(&eps[0]));
        assert!(!t.is_data_peer(&eps[1]));
        // Other activities are not affected; re-admitting a known endpoint
        // evicts nothing.
        let other = endpoint();
        assert!(t
            .admit(admission("y", other, now + HOUR), now, mono)
            .unwrap()
            .1
            .is_empty());
        assert!(t
            .admit(admission("x", eps[5], now + HOUR), now, mono)
            .unwrap()
            .1
            .is_empty());
        assert_eq!(t.len(), MAX_PER_ACTIVITY + 1);
    }

    #[test]
    fn total_cap() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        for i in 0..MAX_ADMISSIONS {
            t.admit(admission(&i.to_string(), endpoint(), now + HOUR), now, mono)
                .unwrap();
        }
        assert_eq!(
            t.admit(admission("z", endpoint(), now + HOUR), now, mono),
            Err(AdmitError::Full)
        );
        // Room is made from expired admissions only.
        let later = mono + IDLE_TIMEOUT;
        let (_, evicted) = t
            .admit(admission("z", endpoint(), now + HOUR), now, later)
            .unwrap();
        assert_eq!(evicted.len(), MAX_ADMISSIONS);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn revoke_by_activity() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let (a, b, c) = (endpoint(), endpoint(), endpoint());
        t.admit(admission("x", a, now + HOUR), now, mono).unwrap();
        t.admit(admission("x", b, now + HOUR), now, mono).unwrap();
        t.admit(admission("y", c, now + HOUR), now, mono).unwrap();
        let mut revoked = t.revoke_activity("x");
        revoked.sort_by_key(|ep| *ep.as_bytes());
        let mut expected = vec![a, b];
        expected.sort_by_key(|ep| *ep.as_bytes());
        assert_eq!(revoked, expected);
        assert!(t.get(&a, mono).is_none());
        assert!(t.get(&c, mono).is_some());
    }

    #[test]
    fn hard_and_idle_expiry() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let (short, idle, busy) = (endpoint(), endpoint(), endpoint());
        let minute = Duration::from_secs(60);
        t.admit(admission("a", short, now + 5 * minute), now, mono)
            .unwrap();
        t.admit(admission("b", idle, now + HOUR), now, mono)
            .unwrap();
        t.admit(admission("c", busy, now + HOUR), now, mono)
            .unwrap();

        // At 6 minutes: `short` is past its deadline but not yet swept.
        let at = mono + 6 * minute;
        assert!(t.get(&short, at).is_none());
        assert!(t.is_data_peer(&short));
        t.mark_connected([busy], at);
        assert_eq!(t.sweep(at), vec![short]);

        // At 11 minutes: `idle` has not been connected for 11 minutes.
        let at = mono + 11 * minute;
        assert_eq!(t.sweep(at), vec![idle]);
        assert!(t.get(&busy, at).is_some());

        // An admission never outlives 24 h.
        let long = endpoint();
        let (a, _) = t
            .admit(admission("d", long, now + 48 * HOUR), now, mono)
            .unwrap();
        assert_eq!(a.until, now + MAX_ADMISSION);
        assert!(t.revoke_activity("c").contains(&busy));
        t.mark_connected([long], mono + MAX_ADMISSION - minute);
        assert!(t.sweep(mono + MAX_ADMISSION - minute).is_empty());
        assert_eq!(t.sweep(mono + MAX_ADMISSION), vec![long]);
    }

    #[test]
    fn one_kind_per_admission() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let (files, calls) = (endpoint(), endpoint());
        t.admit(admission("x", files, now + HOUR), now, mono)
            .unwrap();
        let exeunit = |ep, until| Admission {
            kind: AdmissionKind::ExeUnit,
            ..admission("x", ep, until)
        };
        let (a, _) = t.admit(exeunit(calls, now + 48 * HOUR), now, mono).unwrap();
        // ExeUnit admissions are not capped at 24 h, but by idleness.
        assert_eq!(a.until, now + 48 * HOUR);
        assert_eq!(
            t.get(&calls, mono).unwrap().admission.kind,
            AdmissionKind::ExeUnit
        );
        assert_eq!(
            t.get(&files, mono).unwrap().admission.kind,
            AdmissionKind::Files
        );
        // Neither endpoint can be re-admitted as the other kind.
        assert_eq!(
            t.admit(exeunit(files, now + HOUR), now, mono),
            Err(AdmitError::Kind)
        );
        assert_eq!(
            t.admit(admission("x", calls, now + HOUR), now, mono),
            Err(AdmitError::Kind)
        );
        assert_eq!(
            t.get(&files, mono).unwrap().admission.kind,
            AdmissionKind::Files
        );
        // Both are data peers (no GSB, no broadcasts) and both go on
        // revoke; idleness ends an ExeUnit admission as any other.
        assert!(t.is_data_peer(&calls) && t.is_data_peer(&files));
        assert_eq!(t.sweep(mono + IDLE_TIMEOUT).len(), 2);
        t.admit(exeunit(calls, now + HOUR), now, mono).unwrap();
        assert_eq!(t.revoke_activity("x"), vec![calls]);
    }

    #[test]
    fn stream_caps() {
        let t = Admissions::default();
        let (now, mono) = (SystemTime::now(), Instant::now());
        let a = endpoint();
        t.admit(admission("x", a, now + HOUR), now, mono).unwrap();
        let r = t.get(&a, mono).unwrap();
        let held: Vec<_> = (0..STREAMS_PER_ENDPOINT)
            .map(|_| r.try_stream().unwrap())
            .collect();
        assert!(r.try_stream().is_none());
        // Re-admission keeps the count of streams in flight.
        t.admit(admission("x", a, now + HOUR), now, mono).unwrap();
        assert!(t.get(&a, mono).unwrap().try_stream().is_none());
        drop(held);
        assert!(r.try_stream().is_some());

        // The total cap across endpoints.
        let mut held = Vec::new();
        for i in 0..STREAMS_TOTAL / STREAMS_PER_ENDPOINT {
            let ep = endpoint();
            t.admit(admission(&format!("t{i}"), ep, now + HOUR), now, mono)
                .unwrap();
            let r = t.get(&ep, mono).unwrap();
            held.extend((0..STREAMS_PER_ENDPOINT).map(|_| r.try_stream().unwrap()));
        }
        assert!(t.get(&a, mono).unwrap().try_stream().is_none());
    }
}
