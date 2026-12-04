# Security policy

## Reporting a vulnerability

Please report security vulnerabilities **privately**, through this repository's GitHub security
advisories: on the repository page, open **Security → Advisories → Report a vulnerability**. Do
not open a public issue, pull request or discussion for a vulnerability.

Include what you can: the affected version or commit, the component (for example the service's
`/mcp` auth, signature verification, the store, the GitHub webhook intake), steps to reproduce, and
the impact you see.

The maintainers acknowledge a report within five working days, keep you informed while a fix is
prepared, and credit you in the advisory unless you ask not to be named. Please give us a
reasonable time to release a fix before disclosing details.

## Supported versions

Security fixes are made on the latest release. Until 1.0, there are no long-term support branches:
upgrade to the latest release to receive fixes.

## Scope

In scope: the `sharedcontext` crate (all modules and binaries), the npm package
`@sharedcontext/sdk` (`js/`), the reference container image, the TypeScript tools in
`tools-node/`, and the contract schemas. Out of scope: deployments run by third parties, and
vulnerabilities in dependencies that are already public (report those upstream; `cargo deny` in
CI tracks published advisories).
