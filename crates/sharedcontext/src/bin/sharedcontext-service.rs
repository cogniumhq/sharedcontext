//! `sharedcontext-service`: the core's own binary, which composes nothing: an enabled `jira` or
//! `plane` section is refused (`TrackerNotInBuild`), and so is an enabled `directory` section
//! (`DirectoryNotInBuild`). The command line is [`sharedcontext::service::cli`]; a binary that
//! composes the service calls the same `run` with its [`sharedcontext::service::Composition`].

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sharedcontext::service::cli::run(sharedcontext::service::Composition::default()).await
}
