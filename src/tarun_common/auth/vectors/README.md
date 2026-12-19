# linking.json

Shared test vectors for the sign-in linking rules (`tarun_common.auth.rules`). The notebook's
TypeScript port (`rules.ts`) vendors a copy pinned to the tag and runs the same file; a rule
change means a new tag and both suites updated.

Path in this repo: `src/tarun_common/auth/vectors/linking.json` (shipped inside the wheel as
`tarun_common/auth/vectors/linking.json`).

Shape (`version: 1`):

- `canonical_email`: `{input, expected}`; `expected` is a string, or `null` when the input is not
  a usable address.
- `signin`: `{name, proof, state, expected}`.
  - `proof`: `{provider, subject, email?, email_verified, hd?}`. `email` is already canonical.
    For GitHub it is the verified primary address, absent when there is none.
  - `state`: `{identity_user, email_identity_user}`: the user id that owns this
    (provider, subject), and the user id that holds `proof.email` as an email identity (each
    may be `null`).
  - `expected`: `{action: signin|auto_link|new_account|refuse, user?, reason?, identities?}`.
    `identities` lists what a new account is created with: `google`, `github`, `email:code`,
    `email:google`.
- `link`: `{name, kind: oauth|email, proof, state, current_user, expected}`;
  `expected` is `{action: attach|noop|refuse, reason?, also_email?}`. For `kind: email` the code
  was already verified.

Refusal reasons: `email_has_account`, `google_email_unverified`, `github_no_verified_email`,
`identity_belongs_to_other`, `email_belongs_to_other`.
