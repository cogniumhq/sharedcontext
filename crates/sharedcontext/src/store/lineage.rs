//! The lineage read over the store: [`crate::work::lineage::LineageSource`] read
//! from the keyspaces (`events`, `events_by_node`, `node_state`) and the project header. One pass
//! over `events` per `run`, `record`, `finding` or `sha` key until a reverse index lands with
//! the next store format bump.
use crate::store::record::{composite_key, seq_from_key};
use crate::store::store::FjallStore;
use crate::signed::Registry;
use crate::work::envelope::StoredEvent;
use crate::work::fold::NodeState;
use crate::work::goals::NodeLookup;
use crate::work::lineage::LineageSource;

/// The store as a lineage source. A read error ends the scan where it happened; the answer then
/// covers what was read (the same as a log whose tail is not restored).
pub struct StoreLineage<'a>(pub &'a FjallStore);

impl FjallStore {
    /// MCP `lineage{by, value, …}`: the answer as of the head, or a refusal.
    pub fn lineage(&self, args: &serde_json::Value) -> Result<serde_json::Value, crate::work::lineage::Refusal> {
        crate::work::lineage::lineage(&StoreLineage(self), args)
    }
}

impl StoreLineage<'_> {
    fn stored(&self, seq: u64) -> Option<StoredEvent> {
        self.0.keyspaces().get_record(seq).ok().flatten().map(|r| r.stored(seq))
    }
}

impl LineageSource for StoreLineage<'_> {
    fn head(&self) -> u64 {
        self.0.head()
    }
    fn head_received_at(&self) -> u64 {
        let h = self.0.head();
        (h > 0).then(|| self.stored(h)).flatten().map(|e| e.received_at).unwrap_or(0)
    }
    fn project(&self) -> Option<(String, Option<String>)> {
        self.0.project_meta().ok()?.project.map(|p| (p.id, p.org_id))
    }
    fn node(&self, id: &str) -> Option<NodeState> {
        let l = self.0.node_lookup();
        let n = l.lookup(id).map(|n| n.into_owned());
        n
    }
    fn changes_for(&self, issue: &str) -> Vec<String> {
        self.0.node_lookup().changes_for(issue).into_iter().collect()
    }
    fn node_events(&self, id: &str) -> Vec<StoredEvent> {
        let ks = self.0.keyspaces();
        let (a, b) = (composite_key(id, 1), composite_key(id, u64::MAX));
        let mut out = vec![];
        for g in ks.events_by_node.range(a..=b) {
            let Ok(k) = g.key() else { break };
            // the range also spans ids that extend `id` by 8+ bytes: exact length only
            if k.len() != id.len() + 8 {
                continue;
            }
            if let Some(e) = self.stored(seq_from_key(&k[k.len() - 8..])) {
                out.push(e);
            }
        }
        out
    }
    fn all_events(&self) -> Vec<StoredEvent> {
        (1..=self.0.head()).filter_map(|s| self.stored(s)).collect()
    }
    fn registry_versions(&self) -> Vec<(u64, Registry)> {
        let mut v = vec![(1u64, self.0.policy().registry())];
        v.extend(self.0.project_meta().map(|m| m.registries).unwrap_or_default());
        v
    }
}
