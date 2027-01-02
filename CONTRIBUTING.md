# Contributing

Bug reports, questions and "I tried it with X and this happened" are all useful, and the
last kind is what this project has least of. Reports about identity providers, MCP servers
and clients that are not in the README are especially welcome, whether they worked or not.

For a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Before you write code

Open an issue first for anything beyond a small fix. Two limits decide a lot:

- **Size.** Non-test Go stays under 4,500 lines, so that one person can read all of it. It
  is close to that now, so a new feature usually has to replace something.
- **Scope.** An admin UI, multi-tenancy, SAML, SCIM, response filtering, plugins and other
  policy engines are not planned for the beta. New dependencies are rare.

## Making a change

```sh
make check    # formatting, vet, lint, prose style, size, and tests with -race
```

You need Go 1.26 or later. No Docker: the tests bring their own identity provider, Vault
and servers. CI runs the same command on your pull request.

- Add a test that fails without your change.
- Update the README in the same change if behaviour changes, and add a line to
  `CHANGELOG.md` under `[Unreleased]`.
- Write plainly, and do not use em or en dashes: `make prose-check` refuses them.
- Use [Conventional Commits](https://www.conventionalcommits.org/), such as
  `fix(policy): ...`.

[CLAUDE.md](CLAUDE.md) lists the packages and the security rules that never bend. It is
written for AI sessions, and is just as good a map for people.

## What happens to a pull request

Development happens on a GitLab server that is copied to GitHub, so a pull request cannot be
merged with GitHub's button. It is reviewed on GitHub. When it is accepted, the maintainer
applies your commits to `dev` with you as their author, and closes the pull request with a
link to them.

By contributing you agree that your work is licensed under the [BSD 3-Clause
License](LICENSE).
