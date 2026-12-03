//! Every node of the fold fixture renders — with its state, a record link and its lease holder
//! — from the folded view alone. Snapshots live in `tests/github/snapshots/<node_id>.md`;
//! `UPDATE_SNAPSHOTS=1 cargo test -p sharedcontext --test 'github_*'` rewrites them.

mod common;

use std::path::PathBuf;
use sharedcontext::github::render::{goal_label, marker, parse_marker, render, state_labels};

fn snapshot_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/github/snapshots")
}

fn snapshot_text(b: &sharedcontext::github::IssueBody) -> String {
    format!("title: {}\nlabels: {}\n---\n{}", b.title, b.labels.join(", "), b.body_markdown)
}

#[test]
fn every_fixture_node_renders_state_record_link_and_lease_holder() {
    let views = common::projected_views();
    assert!(views.len() >= 20, "fixture has {} nodes", views.len());
    let cfg = common::render_cfg();
    let mut kinds = std::collections::BTreeSet::new();
    let mut with_claim = 0;
    for v in &views {
        kinds.insert(v.kind.clone());
        let b = render(&cfg, v);
        let body = &b.body_markdown;
        // the marker, first line, parseable back to the node id
        assert!(body.starts_with(&marker(&v.id)), "{}: marker first", v.id);
        assert_eq!(parse_marker(body), Some(v.id.as_str()));
        // state, both as text and as the label
        assert!(body.contains(&format!("**State:** `{}`", v.state)), "{}: state line", v.id);
        assert!(b.labels.contains(&format!("sc:state:{}", v.state)), "{}: state label", v.id);
        assert_eq!(b.labels, state_labels(v));
        // record link
        assert!(body.contains(&format!("[record](https://sharedcontext.example/n/{})", v.id)), "{}: record link", v.id);
        // lease holder
        match &v.claim {
            Some(c) => {
                with_claim += 1;
                assert!(body.contains(&format!("**Lease:** holder `{}`", c.holder)), "{}: holder", v.id);
                assert!(body.contains(&format!("(`{}`)", c.lease_until)), "{}: lease_until", v.id);
            }
            None => assert!(body.contains("**Lease:** none"), "{}: no lease", v.id),
        }
        // covers only as a count; fingerprints never leak
        for fp in &v.covers {
            assert!(!body.contains(fp.as_str()), "{}: fingerprint {fp} leaked into the body", v.id);
        }
        if v.kind == "issue" {
            assert!(body.contains(&format!("**Covers:** {} fingerprint(s)", v.covers.len())));
        }
        // evidence link when the node closed on evidence
        if let Some(c) = v.closed.as_ref().filter(|c| c.mode == "evidence") {
            let run = c.run_id.as_ref().expect("evidence close names a run");
            assert!(body.contains(&format!("**Evidence:** run `{run}`")), "{}: evidence line", v.id);
            assert!(body.contains("https://sharedcontext.example/evidence/"), "{}: evidence link", v.id);
        }
        // no title is never an empty title
        assert!(!b.title.trim().is_empty());
        // deterministic: rendering twice is byte-identical
        assert_eq!(render(&cfg, v), b);
    }
    assert!(kinds.contains("issue") && kinds.contains("change") && kinds.contains("epic"), "kinds {kinds:?}");
    assert!(with_claim >= 1, "fixture has {with_claim} claimed nodes");
}

#[test]
fn golden_snapshots_match() {
    let views = common::projected_views();
    let cfg = common::render_cfg();
    let dir = snapshot_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let update = std::env::var("UPDATE_SNAPSHOTS").map(|v| v == "1").unwrap_or(false);
    let mut mismatches = vec![];
    for v in &views {
        let b = render(&cfg, v);
        let text = snapshot_text(&b);
        let path = dir.join(format!("{}.md", v.id));
        if update || !path.exists() {
            std::fs::write(&path, &text).unwrap();
            continue;
        }
        let want = std::fs::read_to_string(&path).unwrap();
        if want != text {
            mismatches.push(v.id.clone());
            std::fs::write(dir.join(format!("{}.md.actual", v.id)), &text).unwrap();
        }
    }
    assert!(mismatches.is_empty(), "snapshot drift for {mismatches:?} — inspect *.md.actual, then UPDATE_SNAPSHOTS=1 to accept");
}

#[test]
fn change_nodes_render_pr_status_and_linked_issues() {
    let cfg = common::render_cfg();
    let changes: Vec<_> = common::projected_views().into_iter().filter(|v| v.kind == "change").collect();
    assert!(!changes.is_empty());
    for v in &changes {
        let b = render(&cfg, v);
        let pr = v.pr.as_ref().expect("fixture changes have a PR");
        assert!(b.body_markdown.contains(&format!("https://github.com/{}/{}/pull/{}", pr.owner, pr.repo, pr.number)));
        if let Some(s) = &v.pr_status {
            assert!(b.body_markdown.contains(&format!("status `{s}`")));
        }
        for f in &v.for_ {
            assert!(b.body_markdown.contains(&format!("`{f}`")), "{}: for issue {f}", v.id);
        }
    }
}

#[test]
fn relations_and_pins_render_as_text() {
    let cfg = common::render_cfg();
    for v in common::projected_views() {
        let b = render(&cfg, &v);
        if let Some(p) = &v.parent {
            assert!(b.body_markdown.contains(&format!("**Parent:** `{p}`")));
        }
        for bl in &v.open_blockers {
            assert!(b.body_markdown.contains(&format!("`{bl}`")));
        }
        for pin in v.pinned_context.iter().filter(|p| p.text.is_some()) {
            assert!(b.body_markdown.contains(pin.text.as_deref().unwrap()), "{}: pin text", v.id);
        }
    }
}

#[test]
fn goals_mirror_as_labels_on_the_issues_that_serve_them() {
    // GitHub has no goal object (capabilities: goals = mirror); a goal shows as
    // `sc:goal:<slug>` on every issue that serves it, directly or through its parent tree
    let cfg = common::render_cfg();
    let all = common::views();
    let goals: Vec<_> = all.iter().filter(|v| v.is_goal()).collect();
    assert_eq!(goals.len(), 2, "the fixture has two goals");
    let mut labelled = 0;
    for v in all.iter().filter(|v| !v.is_goal()) {
        let b = render(&cfg, v);
        for g in &v.goals {
            assert!(b.labels.contains(&goal_label(&g.slug)), "{}: label for goal {}", v.id, g.goal);
            assert!(b.labels.iter().all(|l| l.len() <= 50), "GitHub caps label names at 50");
            assert!(b.body_markdown.contains(&format!("`{}`", g.slug)), "{}: serves line", v.id);
            labelled += 1;
        }
        if v.goals.is_empty() {
            assert!(!b.labels.iter().any(|l| l.starts_with("sc:goal:")) && !b.body_markdown.contains("**Serves goals:**"), "{}", v.id);
        }
    }
    assert!(labelled >= 20, "{labelled} goal labels (epic-wide goal + a narrow one)");
    let both: Vec<_> = all.iter().filter(|v| v.goals.len() == 2).collect();
    assert!(!both.is_empty(), "many-to-many: some issue serves both goals");
}
