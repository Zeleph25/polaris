//! Per-node metrics, recorded at the send boundary and at verification calls.
//!
//! Both drivers write one JSON-lines file per node per run: a line per round
//! with that round's deltas, then one `summary` line. Byte counts are the
//! lengths produced by [`crate::wire::encode`].

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{NodeId, Round};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub msgs_sent: u64,
    pub bytes_sent: u64,
    pub msgs_recv: u64,
    pub bytes_recv: u64,
    /// Messages that arrived after the end of the round they were sent in
    /// (network runner only; always 0 in the simulator).
    pub late_msgs: u64,
    pub sig_verifies: u64,
    pub sig_verify_ns: u64,
}

impl Counters {
    fn add(&mut self, o: &Counters) {
        self.msgs_sent += o.msgs_sent;
        self.bytes_sent += o.bytes_sent;
        self.msgs_recv += o.msgs_recv;
        self.bytes_recv += o.bytes_recv;
        self.late_msgs += o.late_msgs;
        self.sig_verifies += o.sig_verifies;
        self.sig_verify_ns += o.sig_verify_ns;
    }
}

/// What one tagged part of a run cost and how it ended: for the compiler,
/// one view. `started` and `ended` are rounds; `outcome` is the machine's
/// own word for how the part ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tagged {
    pub tag: u32,
    pub msgs_sent: u64,
    pub bytes_sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<Round>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Round>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// What a node sent of one kind of message, as its machine names them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindSent {
    pub name: String,
    pub msgs_sent: u64,
    pub bytes_sent: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    Round {
        node: NodeId,
        round: Round,
        #[serde(flatten)]
        counters: Counters,
    },
    Summary {
        node: NodeId,
        rounds: u32,
        decision_round: Option<Round>,
        #[serde(flatten)]
        total: Counters,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags: Vec<Tagged>,
        /// The sends by kind of message; they add up to the totals when
        /// the machine names every message it sends.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<KindSent>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    current: Counters,
    total: Counters,
    rounds: Vec<(Round, Counters)>,
    decision_round: Option<Round>,
    tags: BTreeMap<u32, Tagged>,
    kinds: BTreeMap<&'static str, (u64, u64)>,
}

impl Metrics {
    pub fn sent(&mut self, msgs: u64, bytes: u64) {
        self.current.msgs_sent += msgs;
        self.current.bytes_sent += bytes;
    }

    /// Counts sends that belong to part `tag` of the run, on top of
    /// [`Metrics::sent`], which counts every send.
    pub fn sent_tagged(&mut self, tag: u32, msgs: u64, bytes: u64) {
        let t = self.tag_mut(tag);
        t.msgs_sent += msgs;
        t.bytes_sent += bytes;
    }

    /// Counts sends of one kind of message, on top of [`Metrics::sent`].
    pub fn sent_kind(&mut self, kind: &'static str, msgs: u64, bytes: u64) {
        let (m, b) = self.kinds.entry(kind).or_default();
        *m += msgs;
        *b += bytes;
    }

    /// Messages and bytes sent so far, by kind of message.
    pub fn kinds(&self) -> &BTreeMap<&'static str, (u64, u64)> {
        &self.kinds
    }

    pub fn tag_started(&mut self, tag: u32, round: Round) {
        self.tag_mut(tag).started = Some(round);
    }

    /// Records how part `tag` ended; the first call wins.
    pub fn tag_ended(&mut self, tag: u32, round: Round, outcome: &str) {
        let t = self.tag_mut(tag);
        if t.outcome.is_none() {
            t.ended = Some(round);
            t.outcome = Some(outcome.to_owned());
        }
    }

    /// Replaces the outcome of part `tag`, keeping its round.
    pub fn retag(&mut self, tag: u32, outcome: &str) {
        self.tag_mut(tag).outcome = Some(outcome.to_owned());
    }

    fn tag_mut(&mut self, tag: u32) -> &mut Tagged {
        self.tags.entry(tag).or_insert_with(|| Tagged {
            tag,
            ..Tagged::default()
        })
    }

    pub fn tags(&self) -> &BTreeMap<u32, Tagged> {
        &self.tags
    }

    pub fn received(&mut self, msgs: u64, bytes: u64) {
        self.current.msgs_recv += msgs;
        self.current.bytes_recv += bytes;
    }

    pub fn late(&mut self, msgs: u64) {
        self.current.late_msgs += msgs;
    }

    pub fn verified(&mut self, count: u64, elapsed: Duration) {
        self.current.sig_verifies += count;
        self.current.sig_verify_ns += u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
    }

    /// Closes the round: its deltas become a record and join the totals.
    pub fn end_round(&mut self, round: Round) {
        self.total.add(&self.current);
        self.rounds.push((round, std::mem::take(&mut self.current)));
    }

    pub fn decided(&mut self, round: Round) {
        self.decision_round.get_or_insert(round);
    }

    /// Takes the open-round deltas of `inner` into this round. A machine
    /// that runs other machines gives them their own `Metrics` so that their
    /// decisions do not count as its own, and absorbs their work here.
    pub fn absorb(&mut self, inner: &mut Metrics) {
        self.current.add(&std::mem::take(&mut inner.current));
    }

    pub fn decision_round(&self) -> Option<Round> {
        self.decision_round
    }

    /// Totals of the closed rounds.
    /// Everything recorded so far, the open round included: the messages a
    /// node hands to the network in the last round it runs are sent even
    /// if no driver closes that round afterwards.
    pub fn total(&self) -> Counters {
        let mut total = self.total;
        total.add(&self.current);
        total
    }

    pub fn rounds(&self) -> &[(Round, Counters)] {
        &self.rounds
    }

    /// One record per closed round, one for the open round if anything was
    /// recorded in it, and the summary.
    pub fn records(&self, node: NodeId) -> Vec<Record> {
        let mut out: Vec<Record> = self
            .rounds
            .iter()
            .map(|(round, counters)| Record::Round {
                node,
                round: *round,
                counters: *counters,
            })
            .collect();
        if self.current != Counters::default() {
            out.push(Record::Round {
                node,
                round: self.rounds.last().map_or(0, |(r, _)| r + 1),
                counters: self.current,
            });
        }
        out.push(Record::Summary {
            node,
            rounds: u32::try_from(self.rounds.len()).unwrap_or(u32::MAX),
            decision_round: self.decision_round,
            total: self.total(),
            tags: self.tags.values().cloned().collect(),
            kinds: self
                .kinds
                .iter()
                .map(|(name, (msgs, bytes))| KindSent {
                    name: (*name).to_owned(),
                    msgs_sent: *msgs,
                    bytes_sent: *bytes,
                })
                .collect(),
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_open_round_counts() {
        let mut m = Metrics::default();
        m.sent(2, 200);
        m.end_round(0);
        m.sent(4, 400);
        assert_eq!(
            m.total().msgs_sent,
            6,
            "sends of an unclosed round are sent"
        );
        let records = m.records(7);
        assert_eq!(records.len(), 3, "round 0, the open round 1, the summary");
        assert!(matches!(records[1], Record::Round { round: 1, .. }));
    }

    #[test]
    fn rounds_roll_into_totals() {
        let mut m = Metrics::default();
        m.sent(3, 300);
        m.received(2, 150);
        m.end_round(0);
        m.verified(5, Duration::from_micros(10));
        m.decided(1);
        m.decided(2);
        m.end_round(1);
        assert_eq!(m.total().msgs_sent, 3);
        assert_eq!(m.total().sig_verifies, 5);
        assert_eq!(m.total().sig_verify_ns, 10_000);
        assert_eq!(m.decision_round(), Some(1));
        let recs = m.records(4);
        assert_eq!(recs.len(), 3);
        assert!(matches!(recs[2], Record::Summary { rounds: 2, .. }));
    }

    #[test]
    fn tags_count_their_sends_and_keep_the_first_ending() {
        let mut m = Metrics::default();
        m.sent(3, 300);
        m.sent_tagged(1, 2, 200);
        m.tag_started(1, 1);
        m.tag_ended(1, 5, "bottom");
        m.tag_ended(1, 9, "unfinished");
        let t = &m.tags()[&1];
        assert_eq!((t.msgs_sent, t.bytes_sent), (2, 200));
        assert_eq!((t.started, t.ended), (Some(1), Some(5)));
        assert_eq!(t.outcome.as_deref(), Some("bottom"));
        m.retag(1, "decided");
        assert_eq!(m.tags()[&1].outcome.as_deref(), Some("decided"));
        let json = serde_json::to_string(m.records(0).last().unwrap()).unwrap();
        let back: Record = serde_json::from_str(&json).unwrap();
        assert!(
            matches!(back, Record::Summary { ref tags, .. } if tags[0].tag == 1 && tags[0].bytes_sent == 200)
        );
    }

    #[test]
    fn kinds_count_their_sends() {
        let mut m = Metrics::default();
        m.sent(5, 500);
        m.sent_kind("vote", 2, 200);
        m.sent_kind("propose", 1, 100);
        m.sent_kind("vote", 2, 200);
        assert_eq!(m.kinds()["vote"], (4, 400));
        let json = serde_json::to_string(m.records(0).last().unwrap()).unwrap();
        let back: Record = serde_json::from_str(&json).unwrap();
        let Record::Summary { kinds, .. } = back else {
            panic!("the last record is the summary");
        };
        let names: Vec<&str> = kinds.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["propose", "vote"]);
        assert_eq!(kinds[1].bytes_sent, 400);
        // A summary without kinds, as older files have it, still reads.
        let plain = serde_json::to_string(Metrics::default().records(0).last().unwrap()).unwrap();
        assert!(!plain.contains("kinds"));
        assert!(serde_json::from_str::<Record>(&plain).is_ok());
    }
}
