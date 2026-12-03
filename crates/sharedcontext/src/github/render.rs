//! Whole-body rendering of a node view into a GitHub issue (or a sticky PR comment for changes).
//!
//! The render is a pure function of the folded view: no clock, no counters, no sequence numbers in
//! the output, so re-rendering an unchanged node yields byte-identical markdown and the projector
//! can skip the write. Everything agent-internal is rendered as a count or a link, never as content
//! (`covers[]`, `working` notes).

use crate::github::view::NodeView;
use std::fmt::Write as _;

/// Prefix of the hidden marker that ties a GitHub issue/comment to a node. Already written into
/// projected issues and searched before every create: a stored identifier; changing it
/// unlinks every issue already projected.
pub const MARKER_PREFIX: &str = "<!-- sharedcontext:node=";
pub const MARKER_SUFFIX: &str = " -->";
/// Label namespace the adapter owns on GitHub. Labels outside it are left untouched.
pub const LABEL_NS: &str = "sc:";

/// How to link back into the native record. Templates take `{node_id}`, `{digest}`, `{run_id}`.
#[derive(Clone, Debug)]
pub struct RenderConfig {
    /// e.g. `https://sharedcontext.example/n/{node_id}`
    pub record_url: String,
    /// e.g. `https://sharedcontext.example/evidence/{digest}`; `None` renders the digest as text.
    pub evidence_url: Option<String>,
    /// Shown in the footer and the header badge.
    pub system_name: String,
}

impl Default for RenderConfig {
    fn default() -> Self {
        RenderConfig {
            record_url: "https://sharedcontext.invalid/n/{node_id}".into(),
            evidence_url: Some("https://sharedcontext.invalid/evidence/{digest}".into()),
            system_name: "sharedcontext".into(),
        }
    }
}

impl RenderConfig {
    pub fn record_link(&self, node_id: &str) -> String {
        self.record_url.replace("{node_id}", node_id)
    }
    pub fn evidence_link(&self, digest: &str, run_id: &str) -> Option<String> {
        self.evidence_url
            .as_ref()
            .map(|t| t.replace("{digest}", digest).replace("{run_id}", run_id))
    }
}

/// What the projector writes: the whole issue (or comment) body, computed from the fold alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueBody {
    pub title: String,
    pub body_markdown: String,
    /// The `sc:` labels this render asserts. The projector merges them with the labels GitHub
    /// already has outside the namespace (labels are GitHub-owned by default).
    pub labels: Vec<String>,
}

pub fn marker(node_id: &str) -> String {
    format!("{MARKER_PREFIX}{node_id}{MARKER_SUFFIX}")
}

/// Extract the node id from a body that carries the marker.
pub fn parse_marker(body: &str) -> Option<&str> {
    let start = body.find(MARKER_PREFIX)? + MARKER_PREFIX.len();
    let rest = &body[start..];
    let end = rest.find(MARKER_SUFFIX)?;
    let id = rest[..end].trim();
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

/// The labels the adapter asserts for a view: `sc:state:<state>` (+ `sc:gated` when blocked with a
/// gate). A single-select org issue field is preferred where the installation has one;
/// labels are the fallback that always exists.
pub fn state_labels(v: &NodeView) -> Vec<String> {
    let mut out = vec![format!("{LABEL_NS}state:{}", v.state)];
    if v.state == "blocked" && v.is_gated() {
        out.push(format!("{LABEL_NS}gated"));
    }
    // goals are mirrored: one label per goal the node serves (slug ≤ 40 bytes, so ≤ 48 in all —
    // GitHub caps label names at 50)
    for g in &v.goals {
        out.push(goal_label(&g.slug));
    }
    out
}

/// `sc:goal:<slug>`: how a goal shows on the GitHub issues that serve it.
pub fn goal_label(slug: &str) -> String {
    format!("{LABEL_NS}goal:{slug}")
}

/// Merge: keep every label outside the `sc:` namespace, replace the namespace with `asserted`.
pub fn merge_labels(existing: &[String], asserted: &[String]) -> Vec<String> {
    let mut out: Vec<String> = existing.iter().filter(|l| !l.starts_with(LABEL_NS)).cloned().collect();
    for a in asserted {
        if !out.contains(a) {
            out.push(a.clone());
        }
    }
    out
}

/// Dispatch on kind: `change` → PR comment body, everything else → issue body.
pub fn render(cfg: &RenderConfig, v: &NodeView) -> IssueBody {
    if v.kind == "change" {
        render_change(cfg, v)
    } else {
        render_issue(cfg, v)
    }
}

/// Render an `issue` (also `epic`, `task`, `subtask`) node as a GitHub issue.
pub fn render_issue(cfg: &RenderConfig, v: &NodeView) -> IssueBody {
    let title = v
        .title
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| format!("{} {}", v.kind, v.id));
    let mut b = String::new();
    header(&mut b, cfg, v);
    facts(&mut b, cfg, v);
    relations(&mut b, v);
    pinned(&mut b, v);
    description(&mut b, v);
    footer(&mut b, cfg);
    IssueBody { title, body_markdown: b, labels: state_labels(v) }
}

/// Render a `change` node as the body of a sticky comment on its PR (the PR body belongs to its
/// author; the adapter never edits it).
pub fn render_change(cfg: &RenderConfig, v: &NodeView) -> IssueBody {
    let title = v.title.clone().filter(|t| !t.trim().is_empty()).unwrap_or_else(|| match &v.pr {
        Some(pr) => format!("change for {}/{}#{}", pr.owner, pr.repo, pr.number),
        None => format!("change {}", v.id),
    });
    let mut b = String::new();
    header(&mut b, cfg, v);
    if let Some(pr) = &v.pr {
        let _ = writeln!(
            b,
            "**PR:** [{o}/{r}#{n}](https://{h}/{o}/{r}/pull/{n}) · status `{s}`",
            o = pr.owner,
            r = pr.repo,
            n = pr.number,
            h = if pr.host.is_empty() { "github.com" } else { pr.host.as_str() },
            s = v.pr_status.as_deref().unwrap_or("unknown")
        );
    } else {
        let _ = writeln!(b, "**PR:** none linked yet");
    }
    if let Some(h) = &v.head_sha {
        let _ = writeln!(b, "**Head:** `{h}`");
    }
    if let Some(m) = &v.merge_sha {
        let _ = writeln!(b, "**Merge:** `{m}`");
    }
    facts(&mut b, cfg, v);
    if !v.for_.is_empty() {
        let _ = writeln!(b, "**For issues:** {}", v.for_.iter().map(|i| format!("`{i}`")).collect::<Vec<_>>().join(", "));
    }
    relations(&mut b, v);
    pinned(&mut b, v);
    description(&mut b, v);
    footer(&mut b, cfg);
    IssueBody { title, body_markdown: b, labels: state_labels(v) }
}

/// Opening and closing markers of the projector's own part of a body it did not open (body
/// ownership by origin).
pub const SECTION_OPEN_PREFIX: &str = "<!-- sharedcontext:section node=";
pub const SECTION_CLOSE: &str = "<!-- /sharedcontext:section -->";
/// The section's cap, rendered; past it the section is cut with a link to the node.
pub const SECTION_MAX_BYTES: usize = 8 * 1024;
/// GitHub's limit on an issue body, in characters (past it the node is parked).
pub const BODY_MAX_CHARS: usize = 65_536;

pub fn section_open(node_id: &str) -> String {
    format!("{SECTION_OPEN_PREFIX}{node_id} -->")
}

/// Node text inside a section with every section marker and node marker defused (`<!--` →
/// `&lt;!--`), so a title, fact or note that quotes one can neither close the section early, open
/// another one, nor make the opener's issue read as a node's own (`parse_marker`, the marker
/// search): [`splice_section`] finds only the markers the projector wrote, and a section never
/// carries a node marker. GitHub shows the escaped text as written.
pub fn escape_section_markers(text: &str) -> String {
    const MARKERS: [&str; 3] = ["<!-- sharedcontext:section", "<!-- /sharedcontext:section", MARKER_PREFIX];
    if !MARKERS.iter().any(|m| text.contains(m)) {
        return text.to_string();
    }
    let mut out = text.to_string();
    for m in MARKERS {
        out = out.replace(m, &format!("&lt;{}", &m[1..]));
    }
    out
}

/// The marked section for an issue the projector linked but did not open: the header, facts,
/// relations and pinned context, without the opener's description, between the section markers, at
/// most [`SECTION_MAX_BYTES`].
///
/// No node marker: the section's own opening marker names the node. A node marker
/// in the opener's issue made the marker search and inbound `parse_marker` take that issue for
/// the node's own, so a lost ref "healed" as opened here and took over the whole body.
pub fn render_section(cfg: &RenderConfig, v: &NodeView) -> String {
    let mut inner = String::new();
    summary_line(&mut inner, cfg, v);
    facts(&mut inner, cfg, v);
    relations(&mut inner, v);
    pinned(&mut inner, v);
    let mut inner = escape_section_markers(&inner);
    let foot = format!(
        "\n<sub>Rendered by the {} GitHub adapter from the signed log. Edits inside this section are overwritten on the next render; the rest of this body is left as written.</sub>\n",
        cfg.system_name
    );
    let open = section_open(&v.id);
    let fixed = open.len() + 1 + foot.len() + SECTION_CLOSE.len();
    if fixed + inner.len() > SECTION_MAX_BYTES {
        let more = format!("\n… truncated; the full record: {}\n", cfg.record_link(&v.id));
        let mut cut = SECTION_MAX_BYTES.saturating_sub(fixed + more.len());
        while cut > 0 && !inner.is_char_boundary(cut) {
            cut -= 1;
        }
        inner.truncate(cut);
        inner.push_str(&more);
    }
    format!("{open}\n{inner}{foot}{SECTION_CLOSE}")
}

/// Whether `body` carries `node_id`'s node marker outside every `sharedcontext:section`.
/// A marker only inside a section is someone else's issue the node was linked to.
pub fn marker_outside_sections(body: &str, node_id: &str) -> bool {
    let mut rest = body;
    let mut outside = String::with_capacity(body.len());
    while let Some(start) = rest.find(SECTION_OPEN_PREFIX) {
        outside.push_str(&rest[..start]);
        match rest[start..].find(SECTION_CLOSE) {
            Some(rel) => rest = &rest[start + rel + SECTION_CLOSE.len()..],
            None => {
                rest = "";
            }
        }
    }
    outside.push_str(rest);
    outside.contains(&marker(node_id))
}

/// Where a section was put by [`splice_section`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spliced {
    /// Replaced in place between the markers.
    Replaced,
    /// The body had no section (or a broken one): appended once at the end after a blank line.
    Appended,
}

/// `body` with `node_id`'s section set to `section`: replaced in place when both markers
/// are there, else appended once at the end. Every byte outside the markers is kept. The last
/// opening marker counts, so a section whose closing marker was removed is left as text and never
/// swallows the opener's text up to a later one.
pub fn splice_section(body: &str, node_id: &str, section: &str) -> (String, Spliced) {
    let open = section_open(node_id);
    if let Some(start) = body.rfind(&open) {
        if let Some(rel) = body[start..].find(SECTION_CLOSE) {
            let end = start + rel + SECTION_CLOSE.len();
            return (format!("{}{section}{}", &body[..start], &body[end..]), Spliced::Replaced);
        }
    }
    let sep = if body.is_empty() || body.ends_with("\n\n") {
        ""
    } else if body.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    (format!("{body}{sep}{section}\n"), Spliced::Appended)
}

fn header(b: &mut String, cfg: &RenderConfig, v: &NodeView) {
    let _ = writeln!(b, "{}", marker(&v.id));
    summary_line(b, cfg, v);
}

/// The header's visible line (system, kind, state, record link), without the node marker.
fn summary_line(b: &mut String, cfg: &RenderConfig, v: &NodeView) {
    let _ = writeln!(
        b,
        "> **{sys}** · `{kind}` · state **`{state}`** · [record]({rec})",
        sys = cfg.system_name,
        kind = v.kind,
        state = v.state,
        rec = cfg.record_link(&v.id)
    );
    b.push('\n');
}

fn facts(b: &mut String, cfg: &RenderConfig, v: &NodeView) {
    // state line
    let mut flags = vec![];
    if v.claimable {
        flags.push("claimable");
    }
    if v.dependency_blocked {
        flags.push("dependency-blocked");
    }
    let flags = if flags.is_empty() { String::new() } else { format!(" ({})", flags.join(", ")) };
    let _ = writeln!(b, "**State:** `{}`{flags}", v.state);
    if let Some(g) = v.gate.as_ref().filter(|g| g.cleared_seq.is_none()) {
        let _ = writeln!(b, "**Gate:** {} (`{}`) — waiting; not claimable until cleared", g.kind, g.ref_);
    }
    if let Some(es) = &v.external_state {
        let _ = writeln!(
            b,
            "**External signal:** {} reports `{}`{} — recorded, not applied (state is native)",
            es.system,
            es.to,
            es.actor.as_ref().map(|a| format!(" by {a}")).unwrap_or_default()
        );
    }
    if let (Some(sev), Some(pri)) = (&v.severity, &v.priority) {
        let _ = writeln!(b, "**Severity / priority:** {sev} / {pri}");
    } else if let Some(sev) = &v.severity {
        let _ = writeln!(b, "**Severity:** {sev}");
    } else if let Some(pri) = &v.priority {
        let _ = writeln!(b, "**Priority:** {pri}");
    }
    // lease
    match &v.claim {
        Some(c) => {
            let _ = writeln!(
                b,
                "**Lease:** holder `{}` · intent `{}` · until {} (`{}`){}",
                c.holder,
                c.intent,
                iso8601(c.lease_until),
                c.lease_until,
                c.progress.as_ref().map(|p| format!(" · progress: {p}")).unwrap_or_default()
            );
        }
        None => match &v.handoff {
            Some(h) => {
                let _ = writeln!(
                    b,
                    "**Lease:** none · handoff from `{}` to `{}` until {}",
                    h.from,
                    h.to,
                    iso8601(h.grace_until)
                );
            }
            None => {
                let _ = writeln!(b, "**Lease:** none");
            }
        },
    }
    // goals served: GitHub has no goal object, so the goal shows as a line and a label
    if !v.goals.is_empty() {
        let goals: Vec<String> = v
            .goals
            .iter()
            .map(|g| format!("`{}` ({}{})", g.slug, g.state.as_deref().unwrap_or("unknown"), g.weight.map(|w| format!(", weight {w}")).unwrap_or_default()))
            .collect();
        let _ = writeln!(b, "**Serves goals:** {}", goals.join(" · "));
    }
    // covers: count only
    if v.kind == "issue" {
        let _ = writeln!(b, "**Covers:** {} fingerprint(s) (native, run-scoped)", v.covers.len());
    }
    // evidence / record
    if let Some((run_id, run)) = v.evidence_run() {
        if let Some(ev) = &run.evidence {
            let link = ev
                .record_digest
                .as_ref()
                .map(|d| match cfg.evidence_link(d, run_id) {
                    Some(u) => format!(" · [evaluation record `{}`]({u})", short(d)),
                    None => format!(" · evaluation record `{}`", short(d)),
                })
                .unwrap_or_default();
            let _ = writeln!(
                b,
                "**Evidence:** run `{run_id}` · stage {} · coverage {} · confidence {} · {} pass / {} deviation / {} abstain{}{}",
                ev.stage,
                ev.coverage,
                ev.confidence,
                ev.passes,
                ev.deviations,
                ev.abstains,
                ev.sha.as_ref().map(|s| format!(" · sha `{s}`")).unwrap_or_default(),
                link
            );
        }
    }
    // closed
    if let Some(c) = &v.closed {
        let detail = match c.mode.as_str() {
            "evidence" => format!("run `{}`", c.run_id.clone().unwrap_or_default()),
            "override" => format!(
                "steward override: {}{}",
                c.reason.clone().unwrap_or_default(),
                c.policy_clause.as_ref().map(|p| format!(" [{p}]")).unwrap_or_default()
            ),
            "merged" => c.reason.clone().unwrap_or_else(|| "merged".into()),
            _ => c.reason.clone().unwrap_or_default(),
        };
        let _ = writeln!(b, "**Closed:** `{}` ({}) — {detail}", c.outcome, c.mode);
    }
    if !v.close_history.is_empty() {
        let _ = writeln!(b, "**Reopened:** {} earlier close(s) in history", v.close_history.len());
    }
}

fn relations(b: &mut String, v: &NodeView) {
    let mut lines: Vec<String> = vec![];
    if let Some(p) = &v.parent {
        lines.push(format!("**Parent:** `{p}`"));
    }
    if !v.children.is_empty() {
        lines.push(format!("**Children:** {}", codes(&v.children)));
    }
    if !v.open_blockers.is_empty() {
        lines.push(format!("**Blocked by (open):** {}", codes(&v.open_blockers)));
    }
    if !v.done_blockers.is_empty() {
        lines.push(format!("**Blocked by (resolved):** {}", codes(&v.done_blockers)));
    }
    let blocks: Vec<String> = v.edges.iter().filter(|e| e.edge == "blocks").map(|e| e.to.clone()).collect();
    if !blocks.is_empty() {
        lines.push(format!("**Blocks:** {}", codes(&blocks)));
    }
    for edge in ["relates", "duplicates", "split_from", "merged_into", "derived_from"] {
        let targets: Vec<String> = v.edges.iter().filter(|e| e.edge == edge).map(|e| e.to.clone()).collect();
        if !targets.is_empty() {
            lines.push(format!("**{}:** {}", edge.replace('_', " "), codes(&targets)));
        }
    }
    if !v.linked_changes.is_empty() {
        lines.push(format!("**Linked changes:** {}", codes(&v.linked_changes)));
    }
    if !lines.is_empty() {
        b.push('\n');
        for l in lines {
            b.push_str(&l);
            b.push('\n');
        }
    }
}

fn pinned(b: &mut String, v: &NodeView) {
    let pins: Vec<&crate::github::view::PinView> = v.pinned_context.iter().filter(|p| p.text.is_some()).collect();
    if pins.is_empty() {
        return;
    }
    b.push_str("\n## Pinned context\n\n");
    for p in pins {
        let from = if p.node == v.id { String::new() } else { format!(" _(from `{}`)_", p.node) };
        let _ = writeln!(b, "- {}{from}", p.text.as_deref().unwrap_or(""));
    }
}

fn description(b: &mut String, v: &NodeView) {
    if let Some(s) = v.summary.as_ref().filter(|s| !s.trim().is_empty()) {
        b.push_str("\n## Summary\n\n");
        b.push_str(s.trim());
        b.push('\n');
    }
    if let Some(body) = v.body.as_ref().filter(|s| !s.trim().is_empty()) {
        b.push_str("\n## Description\n\n");
        b.push_str(body.trim());
        b.push('\n');
    }
    if let Some(d) = &v.declaration_ref {
        let _ = writeln!(b, "\n**Declaration:** `{d}`");
    }
}

fn footer(b: &mut String, cfg: &RenderConfig) {
    let _ = write!(
        b,
        "\n---\n<sub>Rendered by the {} GitHub adapter from the signed log. State, claims, covers and evidence are native truth; edits to this body are overwritten on the next render, and closing here is a signal, not a close.</sub>\n",
        cfg.system_name
    );
}

fn codes(ids: &[String]) -> String {
    ids.iter().map(|i| format!("`{i}`")).collect::<Vec<_>>().join(", ")
}

fn short(s: &str) -> &str {
    if s.len() > 12 {
        &s[..12]
    } else {
        s
    }
}

/// Unix seconds → `YYYY-MM-DDTHH:MM:SSZ` without a date crate (proleptic Gregorian, Howard Hinnant).
pub fn iso8601(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_roundtrip() {
        let m = marker("tk_01JB0");
        assert_eq!(m, "<!-- sharedcontext:node=tk_01JB0 -->");
        assert_eq!(parse_marker(&format!("hello\n{m}\nworld")), Some("tk_01JB0"));
        assert_eq!(parse_marker("no marker"), None);
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_761_300_000), "2025-10-24T10:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn label_merge_keeps_foreign_labels() {
        let existing = vec!["bug".to_string(), "sc:state:ready".into(), "sc:gated".into()];
        let merged = merge_labels(&existing, &["sc:state:done".to_string()]);
        assert_eq!(merged, vec!["bug".to_string(), "sc:state:done".into()]);
    }
}
