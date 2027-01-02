# Security policy

uBixGate decides what agents may do and holds the credentials they do it with, so a hole in
it matters. Please report one privately.

## Status

uBixGate is a beta and has had **no independent security review**. Read
[what it does not protect against](README.md#what-it-does-not-protect-against) before you
rely on it: several known limits are listed there, and those are not new findings.

## Report a vulnerability

**Do not open a public issue.** Use **Report a vulnerability** under this repository's
[Security tab](https://github.com/ubixsys/ubixgate/security). If that does not work for
you, open an issue that says only that you have a private report, with no details, and the
maintainer will arrange a way to receive it.

Useful to include: the version (`ubixgate version`), the relevant part of the config with
secrets removed, what you did, what happened and what should have.

One person maintains this project, so there is no guaranteed response time. You will be told
when the report has been read, kept up to date, and credited if you want to be. Please allow
up to 90 days for a fix before you publish.

## Which versions get fixes

Only the latest release. While the project is in beta, a fix comes as a new beta.

## In scope

- A call that the policy should have refused, or a tool shown to someone who may not use it
- A token accepted that should not be: wrong signature, issuer, audience or expiry
- A caller's token reaching an upstream, or one person's credential used for another
- A credential or an unredacted argument value in a log, audit record, trace or error
- A tool call with no audit record, or an edited audit log that `audit verify` accepts
- Anything in how releases are built or signed

Problems in an MCP server behind the gateway, or in a dependency, belong with that project.
If the gateway makes one worse, report it here too.
