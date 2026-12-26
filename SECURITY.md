# Security policy

## Reporting a vulnerability

**Do not open a public issue.** Report privately through this repository's
Security tab ("Report a vulnerability").

> **Not set up yet.** The owner has to enable private vulnerability reporting in the
> repository settings and add a monitored e-mail address here before the first
> release. Without the "Report a vulnerability" button, ask whoever gave you this
> software for a private contact.

Please include the version (`noded --version`), the isolation tier
(`driver.name`), and the steps or code that show the problem.

## What counts

Anything that lets one tenant affect another tenant or the host, for example:

- leaving a sandbox on the `kernel` or `hv` tier
- reading or changing another organisation's sandboxes, files, logs or usage
- reaching the host, its private network or cloud metadata from a sandbox
- forging or widening a key, a token, or a message between a cell and its nodes
- running commands without being billed, or making another tenant pay

The `process` tier isolates nothing by design, so running code on the host from
it is not a vulnerability. Making a node use that tier when it is configured not
to is one.

## Supported versions

The project is in development, and [not production-proven](docs/LIMITATIONS.md).
Only the latest release gets fixes. What that page lists as missing is known; a way
to get around something that it says works is not.
