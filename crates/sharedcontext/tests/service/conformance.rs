//! The conformance suite against the core's own composition, which composes nothing; each composing
//! binary runs the same suite with its own.
#![cfg(feature = "conformance")]

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_alone_conforms() {
    let r = sharedcontext::service::conformance::run(sharedcontext::service::Composition::default()).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r.passed.len(), 3, "{r:?}");
}
