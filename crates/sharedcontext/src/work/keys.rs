//! The published fixture's throwaway keys and ids: the seeds behind `fixtures/log-0.2.jsonl`,
//! their pubkeys (listed in `policy/default-policy.json` and `fixtures/registry.json`), the
//! fixture's project id and clock origin, and `Keyring`, the signers derived from the seeds.
//!
//! This is public material (`secret = sha256(seed)` of a published seed): it signs the demo of
//! `ticket-mcp --seed-demo`, the conformance suite's writes and the fixture's own scenario. It
//! bypasses no check of the log, so it is always built; the scenario that replays the fixture is
//! `work::fixture`, behind `test-util`. Never put a real key here.

use crate::signed::Signer;
use crate::work::envelope::Event;

/// Seeds of the throwaway keys (`secret = sha256(seed)`). Pubkeys are listed in
/// `policy/default-policy.json` and `fixtures/registry.json`.
pub const SEEDS: &[(&str, &str)] = &[
    ("steward", "wg-fixture-steward-a"),
    ("system", "wg-fixture-system"),
    ("person", "wg-fixture-reviewer-b"),
    ("adapter", "wg-fixture-adapter-github"),
    ("agent-alpha", "wg-fixture-agent-alpha"),
    ("agent-beta", "wg-fixture-agent-beta"),
    ("agent-gamma", "wg-fixture-agent-gamma"),
    ("agent-chatty", "wg-fixture-agent-chatty"),
    ("agent-delta", "wg-fixture-agent-delta"),
    ("agent-expiring", "wg-fixture-agent-expiring"),
    ("stranger", "wg-fixture-stranger"),
    // org section: a second person (a sponsor that retires) and two agents enrolled in the log
    ("person-c", "wg-fixture-person-c"),
    ("agent-epsilon", "wg-fixture-agent-epsilon"),
    ("agent-zeta", "wg-fixture-agent-zeta"),
    // multi-repo section (sharedcontext/1.1): the code-host key of the project's second repository
    ("adapter-web", "wg-fixture-adapter-github-web"),
];

pub const STEWARD: &str = "28aff74adb3f05e58f67bbee2aa9f33a8d598659b9ebced64abfde72a845751c";
pub const SYSTEM: &str = "5378bd8153ac13952abdc9d876039f5666e9c8f374be64f3a1b26cfec948a78d";
pub const PERSON: &str = "a9b864cba35032392b717fbbd0af60f6779ae4498b9a9bbf5cec3ee2b1bb8bd3";
pub const ADAPTER: &str = "f5a630a19e6e3ab597e4c0506d11a4b7d9265b628e07e05cd8dc371677ba43cb";
pub const AGENT_A: &str = "b6167fe507e58693832d9b76036ae811f8d466e4154598231da25d777adfee53";
pub const AGENT_B: &str = "41a6e3e6821b0bf994169801964e1e7a8c7556a94f7daf806b0c4772fe9f60b9";
pub const AGENT_C: &str = "6a484065dff7943f4a2f1af6276b594fbc3fd0ee73860a17bd3d9e95aa86db30";
pub const AGENT_CHATTY: &str = "0c5376e0549e020346da5d2259aa1908da842d301891c5a31ced2d488cf14d6a";
pub const AGENT_D: &str = "eb35d19ca44fe3577f61c424381c14037e14b35c41b010ae664b88bb60c5951a";
pub const AGENT_EXPIRING: &str = "7270d05480f5f988902acc6fcf7d203ecec50adb0042264a6323f539056061c0";
pub const STRANGER: &str = "736dc4cf4f8975895ee5d8be325ffdf4a51ae13251a84ebdc130b4219fd625ba";
/// Org section: a person added by a `project.policy_set`, then a sponsor that retires.
pub const PERSON_C: &str = "a6648d27d38c9d77632701eb7aba7c1573c877a94c24147a7377ebb6bf26aa4f";
/// Org section: an agent enrolled in the log (`actor.enrolled`) after an `enrol_agent` approval.
pub const AGENT_E: &str = "c0e934d38ac52641321635533b23b22f564587d339b178e4908b0b4983e126c4";
/// Org section: an agent enrolled by another agent holding the `enrol_agents` flag.
pub const AGENT_Z: &str = "522c5559dd8106f65a2b8cb2510840bd81db4bb6bbcf7b613966180ffdb4ccc4";
/// The project id inside the signed fixtures (changing it changes every fixture event id).
pub const PROJECT: &str = "pj_01JBEXAMPLE00000000000001";
pub const FP_SCHEME: &str = "fp-v0";
pub const T0: u64 = 1_761_300_000;

/// The throwaway keys by pubkey.
pub struct Keyring {
    pub signers: Vec<Signer>,
}

impl Keyring {
    pub fn fixture() -> Keyring {
        Keyring { signers: SEEDS.iter().map(|(_, seed)| Signer::from_seed(seed)).collect() }
    }
    pub fn by_pubkey(&self, pubkey: &str) -> Option<&Signer> {
        self.signers.iter().find(|s| s.pubkey() == pubkey)
    }
    pub fn by_label(&self, label: &str) -> Option<&Signer> {
        SEEDS.iter().position(|(l, _)| *l == label).map(|i| &self.signers[i])
    }
    pub fn system(&self) -> Signer {
        self.by_label("system").unwrap().clone()
    }
    /// Sign a built (placeholder-signed) event with the key of its `pubkey`.
    pub fn sign(&self, ev: Event) -> Event {
        match self.by_pubkey(&ev.pubkey) {
            Some(s) => s.sign(ev.unsigned()),
            None => ev,
        }
    }
}
