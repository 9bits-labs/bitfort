# BitFort - Technical Specification

Status: Draft v0.2 (for implementation)
Last updated: 2026-07-03

BitFort keeps project secrets out of plaintext `.env` files. Secrets live encrypted in the
repo (`vault.enc`), decryptable only by authorized developers' keys, and are injected into a
child process's environment at run time via a wrapper (`bitfort run -- npm run dev`). This is
the SOPS/age model with a signed team roster and a runtime injector, packaged as one tool.

---

## 1. Goals and non-goals

### Goals
- No plaintext secret files at rest in the working tree. `vault.enc` is ciphertext; it is safe
  to commit.
- Per-recipient encryption: each authorized developer decrypts with a key that never leaves
  their machine (OS keyring), or, in headless environments, an identity supplied out-of-band
  (see §3.1).
- A **signed team roster** so a malicious change to the recipient list is detectable and
  rejected - adding a recipient requires a maintainer signature.
- A transparent run wrapper that injects secrets into a child process and preserves its exit
  code and signals.
- **One vault, everywhere.** The same encrypted vault drives local dev, teammates, and CI from
  a single Git-tracked source - no re-entering secrets into per-platform dashboards.
- Runs headless on Linux and in CI. The CLI is portable and has no GUI/webview dependency
  (see §9).
- Deterministic, auditable file formats that diff cleanly in Git.

### Non-goals (v1)
- **Runtime memory protection of the child.** Once secrets are in the child process
  environment they are readable by that process, its dependencies, and anything that can read
  `/proc/<pid>/environ`. BitFort removes the at-rest file; it does not sandbox runtime access.
  Documentation must not claim otherwise.
- **Retroactive secret protection.** Ciphertext committed to Git history is permanent. Removing
  a developer does not revoke access to secrets already in history (see §8, Rotation).
- Secret *values* management at the source (rotating the actual DB password on the DB) - BitFort
  can prompt for a new value but cannot rotate upstream systems.
- Cloud sync, audit logging backend, SSO. Trust and distribution ride on Git.

---

## 2. Threat model

| Actor / threat | Mitigated? | How |
|---|---|---|
| Reading `vault.enc` from the repo or Git history | Yes | Ciphertext; only listed recipients' private keys decrypt it. |
| Copying `vault.enc` now and decrypting it later with a quantum computer ("harvest now, decrypt later") | Yes | Every clone, fork and CI runner keeps a copy, so the vault is encrypted to hybrid post-quantum keys: ML-KEM-768 plus X25519 (§3). The file stays safe while either half holds. |
| Forging an Ed25519 signature on a roster or a vault, with a quantum computer or with a better attack on the curve | Yes, in a project of the present format | NIST deprecated Ed25519 on 2026-12-30. Every roster and every vault has two signatures, Ed25519 and SLH-DSA-SHA2-128s, which rests on SHA-256 alone, and a reader requires both (§4.3, §4.4). The trust anchor covers the keys of both (§5.1). A project made before 0.7 has Ed25519 only until a maintainer upgrades it, and what the older rosters say is only as good as Ed25519 was then (§4.6). Someone who forges Ed25519 and can push can still stop the commands of a project (§4.6). |
| AI tool / grep scraping a plaintext `.env` at rest | Yes | No plaintext file exists in the tree, and `status` names a `.env*` file in the project root that still holds a vault value (§6). |
| Attacker with repo write access adds their own public key to the roster to be encrypted-to on next update | **Yes (v1 core feature)** | Roster is signed by a maintainer; unverified roster changes are rejected before any encryption. See §5. |
| Removed developer decrypting **future** secrets | Yes | `bitfort rotate` re-encrypts without them. |
| Attacker with repo write access overwriting `vault.enc` with **their own** values (e.g. `LD_PRELOAD`, `NODE_OPTIONS`) to attack whatever `run` starts | **Yes** | Every `enc_pubkey` is public, so anyone can encrypt a file the team decrypts. The payload is therefore **signed** inside the ciphertext, and every read verifies that signature against the verified roster and refuses a vault no member wrote (§4.4). |
| Attacker with repo write access replacing the **whole `.bitfort/`** with a project of their own, the members' public keys in its roster | Yes, where the first `config.toml` is in a full git history, or with the anchor pinned | Every signature in such a project is good, and nothing signs `config.toml`. Every command compares its trust anchor and project id with the first ones committed in HEAD's history, and with `BITFORT_ANCHOR` where that is set, which needs no history (§5.1). Without the pin it is not seen in a shallow clone, on a branch with unrelated history, after a history rewrite in a fresh clone, or as a new project in another folder (§5.1). |
| Attacker with repo write access restoring an **older, validly-signed** `vault.enc` from history, to bring back a superseded value | Yes, for a vault whose history git holds, in a full git repository | A payload signed for an older `roster_version` is refused on every read, which covers the case that matters most: a vault predating a `member rm` cannot be replayed to hand back what the removed member knew. A vault restored from *within the same roster version* (an ordinary `set`, later changed) verifies, so git is the witness: a `vault.enc` that repeats a version that a later commit in HEAD's history replaced is refused (§4.4), at every path the project was committed at, so a commit that moves or renames the project folder, or replaces it with a submodule, does not start the vault's history again. Like anti-rollback, this needs the history; outside a repository or in a shallow clone it cannot run, and that is reported (§4.3). The same signed payload encrypted again by a holder of a decryption key, which makes a file no commit holds, is refused by a read that opens the vault; a read with no identity reports that it did not check for one (§4.4, §7.2). It does not see a version that only ever existed on a branch HEAD's history does not hold (§4.4). A copy of `.bitfort/` committed in another folder is refused while git tracks both (§4.4). Rotating the underlying credential remains the real fix for a leaked value (§8). |
| Replaying a valid vault from another environment or another project | Yes | The signed payload carries `env` and `project_id`; both are checked on decrypt (§4.4). |
| A secret removed with `bitfort unset` coming back through an ordinary merge, so a value withdrawn on one branch is live again | Partially | `resolve` merges three-way against the common ancestor, so an *accidental* merge no longer undoes a deletion (§4.5). All three inputs are index stages, never the conflict markers in the file, so nobody can hand the merge a chosen ancestor or force it onto a two-way path by writing `vault.enc`. What remains is that whoever can push chooses the *branch point*, and so the ancestor: a branch taken before a secret was first set makes their side read as **adding** it, which is an ordinary conflict-free merge, and a branch taken before the vault existed produces an add/add with no ancestor at all. A merge commit that holds the vault of one side unchanged is accepted too: a person can choose that side on purpose. Both are indistinguishable from a teammate legitimately adding that name. `resolve` therefore names every secret a merge adds, changes or removes, and warns whenever it has no ancestor. Closing it needs a monotonic vault version or deletion tombstones in the signed payload (§4.4). |
| A **roster member** re-encrypting the vault to their own extra key, so someone with no seat can read every value | Partially | A signature says who wrote a file, not who can open it, so every read also checks that the ciphertext carries exactly as many recipient stanzas as the roster it was written for has members (§4.4). Only the size of the audience is checkable - a stanza does not name its recipient - and a member who can read the values can pass them on by other means; the check catches the file that quietly stays readable to an outsider. |
| A **roster member** (or anyone who compromises one member's key) putting `LD_PRELOAD`, `PATH`, `NODE_OPTIONS`, `GIT_CONFIG_*`, ... in the vault, to run their own code in every teammate's `bitfort run` | Partially | A signature says a member wrote the vault, not that a member may execute code on every teammate's machine. No command writes such a name into a vault, and `run` and `export` refuse to turn one into an environment (§7), which bounds the blast radius; it is a bound, not a sandbox, since an interpreter has other hooks. |
| A secret's **name** being a shell command (`BAD; touch /tmp/PWNED #`), to run under the documented `eval "$(bitfort export --format shell)"` recipe | Yes | Every name entering a vault must be an environment variable name, checked on `set`, on a merge, and on decrypt; both exporters refuse to render one that is not (§4.4, §6). |
| A secret's **value** carrying terminal escapes, to spoof or clear the terminal of whoever exports or reads it | Partially | `--format dotenv` and `--format json` escape every control character. `--format shell` cannot: its output is `eval`ed and must be byte-exact in POSIX `sh`, which has no in-quote escape (§6). There the guard is that `export` refuses a terminal without `--force`. |
| Reverting `keys.json` to an older signed roster to silently re-add a removed member | Yes | Anti-rollback: `roster_version` must be >= the highest version ever committed for that file; downgrades are rejected (§4.3). |
| Rollback in a shallow clone (`actions/checkout` defaults to `fetch-depth: 1`) | Partially | The roster chain still verifies from `chain.json`, but truncated history cannot witness the highest committed version, so the ceiling is not trustworthy. BitFort reports it and `verify --strict` fails; CI should set `fetch-depth: 0` (§4.3, §7.1). |
| Cross-environment access (dev member reading prod secrets) | Yes | Each environment has its own roster and vault; prod is encrypted only to its own members (§4.1). |
| Removed developer decrypting secrets already in Git history | No (non-goal) | Requires rotating the upstream secret value; BitFort surfaces this in `rotate`. |
| Reading secrets from the running child process / its memory / `environ` | No (non-goal) | Secrets are plaintext at run time by design. |
| Stealing a developer's private key | Partially | Keys are in the OS keyring (Keychain / Credential Manager / libsecret). BitFort inherits OS protections; no extra hardening in v1. |
| Compromise of the CI identity in the CI secret store ("secret zero") | Partially | CI decrypts with one BitFort identity stored in the CI platform's own secret store. Whoever holds it can decrypt the vault, so it is treated as a dedicated, least-privileged, rotatable member (see §3.1, §8). BitFort does not remove the platform's root-of-trust; it consolidates N secrets into 1 rotatable key. |

---

## 3. Identity and keys

A BitFort **identity** consists of two secrets, both generated locally on first use, and the three
keypairs that they give:

1. **Encryption key** - hybrid post-quantum: ML-KEM-768 plus X25519 (X-Wing), used as an `age`
   `pq` recipient/identity. Encrypts/decrypts the vault. The public key is `age1pq1...`
   (1,959 characters); the secret key is `AGE-SECRET-KEY-PQ-1...` (77 characters, a 32-byte
   seed).
2. **Signing key** - Ed25519, used to sign roster changes and vault payloads (a KEM cannot sign).
   The secret is a 32-byte seed.
3. **Post-quantum signing key** - SLH-DSA-SHA2-128s (FIPS 205), which signs the same payloads. It is
   derived from the Ed25519 seed and never stored. The public key is 32 bytes and a signature is
   7,856 bytes.

**How the third key is derived.** HKDF-SHA-256 with the 32-byte Ed25519 seed as input, no salt and
the info `bitfort-slh-dsa-sha2-128s-v1` gives 48 bytes: `SK.seed`, `SK.prf` and `PK.seed` of FIPS 205,
16 bytes each, in this order. So an identity from an older build has the key already, and the
keyring entry, `BITFORT_SIGN_IDENTITY` and an identity file keep their form. Whoever breaks the curve
gets the scalar, which is a part of the SHA-512 of the seed, and not the seed, so not this key.
Whoever steals the seed has both signing keys, as with the keyring entry before.

The 48 bytes are in a buffer that is wiped, and `slh-dsa` is built with its `zeroize` feature, without
which its key is not wiped on drop. Only a command that signs, or that shows the public key, derives
the key. `check-heap-wipe.sh` looks for the raw bytes of `SK.seed` and `SK.prf` too (invariant 6).

**One function signs any other payload.** `bitfort-core` has a public function that signs with both
keys of a 32-byte seed, and one that verifies. It takes a label and a payload, never signing bytes:
both signatures are over `bitfort-payload-v1\n`, the length of the label as 8 bytes, big-endian, the
label, and the payload. So nothing it signs can be a roster or a vault, whose signing bytes start
with another tag. The binary does not call it, and it knows nothing of tokens or licenses.

Why SLH-DSA and not ML-DSA-65: it rests on SHA-256 alone, as the digests, the chain and the anchor do.
Its public key is small, and the roster repeats every member's key in every version. The cost is time:
one signature takes about 90 ms on an arm64 machine with SHA-256 instructions, and several times that
without them. Only a command that signs pays it. Ed25519 stays as the other signature: older builds
read it in their history checks (§4.6), and it covers a defect in the SLH-DSA code, which nobody has
audited.

Public halves of all three keys are published into the roster (`.bitfort/keys.json`) and are safe to
commit.

Rationale for using the audited `age` crate rather than raw KEM primitives: `age` implements the
full scheme (per-recipient X-Wing encapsulation through HPKE -> wrapped ChaCha20-Poly1305 file
key). We do not hand-assemble the KEM or the AEAD layer.

Why post-quantum: `vault.enc` sits in Git, so every clone keeps a copy that a later quantum
computer could decrypt. The hybrid key stays as strong as X25519 if ML-KEM-768 is broken, and as
strong as ML-KEM-768 against a quantum computer. `age` deprecated X25519-only keys on 2026-12-01.
BitFort builds `age` without its `legacy` features, so the binary holds no X25519-only encryption
or decryption code. It refuses an X25519-only key from bitfort 0.1.0-rc.1 with an error that names
it; no stable release used one.

### 3.1 Identity source (keyring or headless)

Private keys are loaded from one of two sources, resolved in this order:

1. **`BITFORT_IDENTITY` environment variable** - the age identity string (and, when signing is
   required, `BITFORT_SIGN_IDENTITY`). If set, it wins. This is the headless/CI/container path:
   no OS keyring is available on an ephemeral runner.
2. **`BITFORT_IDENTITY_FILE`** - path to a key file with the same contents. Convenience for
   mounted-secret setups.
3. **OS keyring** via `keyring-rs` (the default on developer machines):
   - macOS: Keychain
   - Windows: Credential Manager
   - Linux: Secret Service (libsecret) / kwallet

   Keyring storage: service `bitfort`, a single account `identity` holding both the
   encryption and signing keys as one entry - so unlocking the identity is one keyring access
   (one macOS authorization prompt), not one per secret. The identity's *key
   fingerprint* - `bfk2:` and 128 bits of a SHA-256 over the three public keys - names it in CLI
   output, not in the keyring. No check uses it. A person can compare it, so it covers the signing
   keys too: whoever changes an invite on its way can replace one key and keep the others. A label in
   the hash keeps its digits different from those of the **trust anchor** (§5.1), which hashes the
   same keys. A member whose post-quantum key the roster does not hold shows the older form, `bfk1:`
   over the other two keys. `keygen` and `identity new` print both forms and say which one a roster
   without the post-quantum key shows, so a person can compare the older one too.

Notes:
- `BITFORT_IDENTITY` without `BITFORT_SIGN_IDENTITY` is a **read-only identity**, from the
  environment or from an identity file. It decrypts and authenticates a vault, so `run`, `get`,
  `list`, `export`, `scan`, `status` and `verify` work. Every command that writes refuses it
  (`LocalKey::into_identity` returns `Error::ReadOnlyIdentity`) before it changes a file, and it
  never falls through to the keyring: that would write as a different member than the one the
  environment names. It cannot write a vault that readers accept, because every vault carries a
  member's signature (§4.4, invariant 7) and the signing key is not there.
  `BITFORT_SIGN_IDENTITY` without `BITFORT_IDENTITY` is an error, and does not fall through to
  the identity file or the keyring. A keyring entry always holds both keys; an entry with one is
  damaged.
- A member whose post-quantum key is not in the roster (§4.3) reads and cannot write, whatever keys
  they hold. The refusal says to send the invite that `keygen` prints to a maintainer (§5.2).
- A runner that only reads gets `BITFORT_IDENTITY` alone. A runner that writes gets both, and
  still must not mutate the roster; that is enforced by giving it a plain member seat.
- An empty variable counts as unset. A CI platform gives a job that may not read its secrets an
  empty string (on GitHub Actions, a pull request from a fork), and that job has no identity,
  not a broken one, so `verify --strict` reports its vault as not checked (§5.5). An empty
  `BITFORT_SIGN_IDENTITY` next to a `BITFORT_IDENTITY` is a read-only identity; an empty
  `BITFORT_IDENTITY` next to a `BITFORT_SIGN_IDENTITY` is refused.
- The CI identity is a normal roster **member** with its own keypair - added via `member add`
  like any teammate, then its private key placed in the CI platform's secret store. It is not a
  shared human key. This keeps it independently revocable and rotatable (see §8).
- On Linux with no Secret Service available (headless), only sources 1 and 2 work; BitFort emits
  a clear error pointing at `BITFORT_IDENTITY` rather than a cryptic keyring failure.

---

## 4. File and storage architecture

```
my-project/
├── src/
├── package.json
└── .bitfort/
    ├── config.toml            # project settings (schema, project_id, environments)
    ├── scan-ignore            # optional: keys `scan` does not look for (§6)
    └── environments/
        ├── development/
        │   ├── keys.json      # signed roster for this environment (public keys only)
        │   ├── chain.json     # every predecessor of keys.json, signed, in order
        │   └── vault.enc      # age-encrypted secrets, one recipient stanza per member
        │                      #   (plus the `-grease` decoy age writes into every header)
        └── production/
            ├── keys.json      # a *different*, usually smaller roster
            ├── chain.json
            └── vault.enc
```

Every file is committed to Git. None contains plaintext secrets or private keys.

The sections below give the shape of each file and the reasoning behind it.
[`FORMAT.md`](FORMAT.md) is the byte-exact companion: field sets, encodings, the signing-byte
construction, and generated test vectors that a compatible implementation can check itself
against. Where the two disagree about bytes, `FORMAT.md` is authoritative, because its vectors
are pinned by a test.

### 4.1 Environments and least privilege

Secrets are partitioned into named **environments**, each with its **own roster and vault**.
This is deliberate: the goal is "one source of truth across laptop, team, and CI," but you
must not put production database credentials in every junior developer's vault. Separate rosters
let `production` be encrypted to a small subset (leads + the CI prod identity) while `development`
is encrypted to everyone.

- A command targets one environment via `--env <name>` (default `config.default_env`).
- Rosters are independent: being a member of `development` grants nothing in `production`.
- A CI job for a given deploy uses the identity that is a member of that environment only (a prod
  deploy runner holds the `production` identity; it cannot read `development` and vice versa).
- v1 ships with `development` created by `init`; `bitfort env add <name>` creates more.

### 4.2 `config.toml`
```toml
schema_version           = 3
project_id               = "b3f1c2..."   # random, stable per repo
default_env              = "development"
environments             = ["development", "production"]
trust_anchor_fingerprint = "bf3:9c2a…"   # see §5.1; pins the root of trust out of the roster file
```

Every name in `environments`, and `default_env`, must be a safe single path component (letters,
digits, `-`, `_`), checked when the file is parsed rather than only when `env add` writes one.
The name is joined under `environments/` to build every roster, chain and vault path, and
`config.toml` is an ordinary tracked file a merge or a pull request can change, so an unchecked
`../../evil` walks a vault write out of the project.

`default_env` decides which environment a command with no `--env` uses, and the file is unsigned: a
member of `production` who can push can make a teammate's bare `bitfort run` use it. The teammate has
to be a member of that environment, so this gives nobody a value they could not read. A roster cannot
sign the field, since each environment has its own. So bitfort keeps the last `default_env` it saw for
each project id in the git directory (`bitfort/default-env`), and a command that uses the default
prints a warning when `config.toml` holds another one, once. A command with `--env` neither warns nor
changes the kept name. The linked worktrees of a clone share the file, with a name for each: a new
worktree is compared with the last name that any of them saw, and work in turn on two branches with
different names is not told as a change. A new clone and a folder outside git have nothing to compare
with.

### 4.3 `keys.json` (signed roster, per environment)
```json
{
  "schema_version": 3,
  "project_id": "b3f1c2...",
  "env": "development",
  "roster_version": 7,
  "prev_digest": "sha256 hex of v6's signing bytes, null at version 1",
  "signed_at": "2027-01-15T09:30:00Z",
  "signed_by": "ed25519:MCowBQ...",
  "members": [
    {
      "name": "alice",
      "enc_pubkey":  "age1pq1qxy...",
      "sign_pubkey": "ed25519:MCowBQ...",
      "pq_pubkey":   "slh-dsa-sha2-128s:q83v...",
      "role": "maintainer",
      "kind": "person",
      "added_by": "alice",
      "added_at": "2026-07-03T00:00:00Z"
    }
  ],
  "signatures": [
    {
      "signer": "alice",
      "sign_pubkey": "ed25519:MCowBQ...",
      "signature": "base64(ed25519 sig over the signing bytes; see below)"
    },
    {
      "signer": "alice",
      "sign_pubkey": "slh-dsa-sha2-128s:q83v...",
      "signature": "base64(slh-dsa sig over the same signing bytes)"
    }
  ]
}
```

**Signing bytes (must be exact and implementation-independent).** Do not "sort keys and strip
whitespace" ad hoc - that under-specifies number formatting, unicode escaping, and duplicate
keys, and a byte-for-byte disagreement silently breaks verification. The signed payload is the
**RFC 8785 JSON Canonicalization Scheme (JCS)** serialization of `{schema_version, project_id, env,
roster_version, prev_digest, signed_at, signed_by, members}` (the object without `signatures`),
prefixed with a domain-separation tag `"bitfort-roster-v1\n"` before signing. `signatures` is never
part of the signed bytes. `prev_digest` is always serialized, as `null` at version 1: signing bytes
whose shape depends on a value are not deterministic.

**Two signatures, and both must verify.** `signatures` of a roster of schema 3 holds exactly two
entries: the Ed25519 one, then the SLH-DSA one, each in standard base64, by the two keys of one member.
Both sign the signing bytes above. The SLH-DSA signature is the pure form of FIPS 205 with the context
string `bitfort-pq-v1`, and is deterministic, so test vectors can pin it. One entry, a third one,
another order or one signature that does not verify is a refusal. The schema version is in the signed
bytes, so a file cannot drop a signature by a claim to be older.

**The key for the second signature comes from the roster, never from the entry.** `signed_by` names the
Ed25519 key. The member with that key in the roster before gives the `pq_pubkey` that must verify, and
the `sign_pubkey` of the second entry must be the same text. The first roster of schema 3 in an
environment has no such roster before it: §5.1 says whose key counts there.

**`pq_pubkey` is a key or `null`.** Every member of schema 3 has the field. `null` says that the roster
does not have the key: the member was in the roster before the upgrade (§4.6), joined with an invite of
an older build, or has no signing key at all (§7.2). Such a member is a recipient of the vault and
signs nothing. A roster or a vault that such a member signed with Ed25519 alone is refused, so a
forged Ed25519 signature in the name of a member is worth nothing. At least one maintainer must have
the key, or no one could sign the next roster. No command can remove the last one: the signer has the
key and cannot remove themselves (§5.4).
A key has one encoding, and two members may not have the same one.

**`kind` says what holds the key.** It is a field of its own, next to `role`: `role` decides what a
member may sign, and `kind` decides nothing (§7.2). A member of any kind can have either role.

| `kind` | Meaning |
|---|---|
| `person` | A person holds the key. |
| `agent` | An AI agent holds the key. |
| `service` | Another program holds the key: a CI job, a server, a deploy. |
| `unknown` | No maintainer has said. No command sets it on purpose: a member gets it from a roster of schema 1 (§4.6), from an invite that does not say, or from the rosters that `env add` reads (§5.2). |

**`signed_at` and `signed_by` say when and by whom this version was signed.** The rosters in
`chain.json` then say who added, marked or removed a member, and when. Both are set when the version
is made, and both are in the digest, so nobody can change them later without making another roster.

`signed_at` is in UTC and in exactly the form `YYYY-MM-DDThh:mm:ssZ`. No command signs another form.
The clock of the signer gives it and no check uses it, so it is a claim, as `added_at` and the time
in the vault are. No rule may order two rosters by it (§4.5).

`signed_by` is the `sign_pubkey` of the maintainer who signed. A roster of schema 2 verifies only
with a signature by that key, and the validity rules below apply to that key. In schema 1 the signer
is only in `signatures`, which nothing signs: another maintainer of the roster before it, one whom
this version removes included, can sign the same bytes and take the place of the real signer, and
every check passes. The name to show is the one that this key has in the roster before it, or at
version 1 in the roster itself.

Every roster from schema 2 on has these two fields, and every member in it has `kind`, `unknown`
included, so whether a field is present never depends on its value. A roster of schema 1 has none of
the three, and its signing bytes are what they were. The schema version is signed, so it decides
which of the two shapes applies. Any of the three in schema 1, where the signature would not cover
it, is refused, also as `null`. So is a roster of schema 2 where one of them is missing, is `null`
or has another form. The file is refused when it is parsed, and that holds for each roster in
`chain.json` too.

No command lets a user choose a kind outside the table. One that copies a kind copies any (§5.2). A
reader accepts any `kind` of 1 to 32 lowercase letters (a-z), signs it again as it is, and shows it,
so a kind that a later build adds does not change the format (§4.6). That is safe because the kind
decides nothing. Any other form is refused, so a value cannot change what a terminal shows. Whoever
counts the members that are not people counts a kind they do not know as one of them, and lists
`unknown` apart.

**The chain lives in the tree, not in Git history.** `chain.json` next to `keys.json` holds every
predecessor - versions 1..N-1, signed, in order - and `keys.json` holds version N. History is a
poor chain store: `git log` applies history simplification, so a merge can hide a committed
version; a shallow clone carries no predecessors at all; and any git failure reads as "no
history". Reading the chain from a file makes verification **total** - it works in a shallow
clone, in an exported tarball, and with no `git` binary on `PATH`. Git keeps exactly one job, the
anti-rollback witness, because that check needs an append-only record nothing in the working tree
can provide. So the `git` that answers must not be the repository's: bitfort runs `git` (and
`import --from dotenvx` runs `dotenvx`) only from an absolute `PATH` entry, and gives it a `PATH`
without the relative entries. A relative entry, such as `node_modules/.bin`, `.` or an empty one,
is a folder of whatever repository the command runs in; one that holds the program gets a warning.

**Validity rules:**
- A roster is **structurally valid** if its signer is a member whose `role == "maintainer"` **in the
  previous valid roster** (`roster_version - 1`), which is read from `chain.json`, and the signature
  verifies over the signing bytes: both signatures from schema 3 on, with the two keys that the
  previous roster gives that member, and the Ed25519 one before. This chains trust from
  the init anchor forward and stops an attacker forging the maintainer set. (Bootstrapping:
  `roster_version` 1 is self-signed by the initializer, whose fingerprint is the trust anchor. In an
  upgraded project the anchor is that of the person who signed the first roster of schema 3 -
  see §5.1.)
- **`prev_digest` pins the predecessor by content**: the SHA-256 of v(N-1)'s signing bytes.
  Adjacency by version alone would let a repo-write attacker substitute a different,
  differently-signed v(N-1) into the chain file; the digest breaks that link instead.
- **Anti-rollback (monotonic version).** A validly-signed *old* roster is still a valid roster, so
  signature-checking alone does not stop a revert that silently re-adds a removed member. `verify`
  and every write path therefore also require `roster_version` to be **>= the highest version ever
  committed for this environment's `keys.json`** (`git rev-list --full-history` over HEAD, the
  default branch and the other side of an open merge, counting only revisions signed by a maintainer
  of the roster being verified, so neither unsigned garbage in history nor a roster that a removed
  maintainer signs with their old key can wedge the project; and the verified roster counts as
  superseded when any committed
  `keys.json` or `chain.json` holds a next roster that one of its maintainers signed, because a
  squash merge can commit several membership changes as one, the last signed by a maintainer the
  verified roster does not list, and can commit `keys.json` and `chain.json` apart; and a next
  roster that only a `chain.json` at another path holds would otherwise lie there unseen until a
  removal and then count as the first one, §4.5). Two rosters that follow the same one are the case
  a version cannot decide: §4.5 says which counts, and a roster that follows one that came later
  does not raise the ceiling. The history read is that of
  every path that ever held this environment's `keys.json` (each name compared as the disk compares
  it: without case, and on macOS with the folds that reach ASCII, `ſ` for `s`, the Kelvin sign for
  `k`, `ß` for `ss` and the ligatures `ﬀ` to `ﬆ`), in the repository and, for a project inside a
  submodule, in each repository that holds it, however deep: a commit chooses paths, and a copy of
  `.bitfort/` elsewhere, or the project folder replaced by a link or a submodule, would otherwise
  start a history of its own. The repositories that hold a submodule are found on disk (the nearest
  folder above a `.git` file that has a `.git`; the walk ends at a linked worktree made by `git
  worktree add`, whose `.git` is a file too, because the work tree that holds it is on a branch of
  its own), not through git's record of its submodules, which compares names exactly and missed a
  submodule checked out under another spelling of its name. A shallow repository, the project's own
  or one that holds it, is read too, since a downgrade its history shows is one; when nothing read
  refuses, the check reports a shallow repository. That is decided after every repository is read,
  so a project folder replaced by a shallow submodule (`shallow = true` in `.gitmodules`) cannot
  hide the full history above it. Every command that reads or writes an environment refuses while
  `.bitfort`, `environments` or the environment's folder is a symbolic link, holds a `.git`, or is a
  folder of another name that the disk opens by this one (by case, or by a Unicode fold such as `ſ`
  for `s` on macOS), and while `keys.json`, `chain.json` or `vault.enc` is a symbolic link or a file
  of such another name: git records a write through a link where the link leads, a write into a
  submodule in that repository, and a write to a folder or file named otherwise under that name,
  which a write keeps, so a commit that put any of them in place left every later roster where the
  check may not read all of the history. A signed file that is a link also holds no roster or vault
  in history, where git stores the link, and a read follows it wherever it leads: committed as a
  link to a pipe or to `/dev/zero`, it made every command that read the file hang. The index
  gets the same look: git folds ASCII case only, and macOS also opens
  `environmentſ` or `keyſ.json` by the name with `s`, so a fresh clone of a commit that moved the
  files under such a spelling holds them under the exact names on disk and the other spelling in the
  index, and `git commit -a` then records each honest change under it. The ceiling reads those
  spellings (the three names below `.bitfort` are compared as above), and so the index is looked at
  too: one listing from the work-tree root of every entry below a `.bitfort`, and every command
  refuses while an entry that opens this environment's `keys.json`, `chain.json` or `vault.enc` on
  disk spells `.bitfort`, `environments`, the environment's folder or the file otherwise. Only the
  names from `.bitfort` down are compared: git stores a project folder composed (`é`) where the disk
  may keep it decomposed, and an entry that opens none of the signed files, such as a
  `.BITFORT/README`, is not looked at. The message names the repair, `git rm --cached -r` of the
  tracked spelling and then `git add` of the exact path. History holds each file as git stores it,
  and a `.gitattributes` rule with `working-tree-encoding`, `filter` or `ident` makes git store a
  file in another form than the one checked out: committed before a maintainer's next change, it
  would have that change stored where it no longer reads as a roster, so it could not count. Every
  command refuses while such a rule applies to the environment's `keys.json`, `chain.json` or
  `vault.enc`, so no change is written under one (`text` and `eol` change line endings only, which
  the parsers accept). Removing a rule that was committed leaves the files git stored converted, and
  `git status` can show no change: git trusts its record of the file's stat data. So every command
  also refuses while git's stored copy of one of those files differs from the file on disk, line
  endings set aside (`text` and `eol` rules are harmless), and git reports the file unchanged; every
  index entry that opens one of the files is compared, and the rules are looked up under the path
  each entry has. The message says which side reads as the file, and names both repairs: `git add
  --renormalize .bitfort` and a commit keeps the file on disk, and `git checkout -- <file>` restores
  the stored copy. The pre-commit hook (`scan --staged`) refuses a commit that stages one of these
  files, under any spelling that opens it, in another form than the file on disk, which is how a
  rule that converts on `git add` shows before the commit is made. Known limits: a validly signed
  roster that never reached HEAD or the default branch (a pull request that was abandoned, say, in
  which a maintainer stepped down) is not caught when it is put back and none of its maintainers
  signed a roster committed after it; a commit that stores a signed file converted, made with no
  hook and rolled back before the maintainer's next bitfort command, leaves no trace to refuse;
  likewise an alias spelling of the files pulled between bitfort's write and a `git commit -a` made
  with no hook, then moved back by a later commit; and for a project that already lives in a
  submodule, a superproject commit that points the submodule at another repository, whose history
  holds only an older roster, is not caught, because no history read then holds the newer one. The
  default branch is `origin/HEAD`, else a local `main`, else a local `master`, each read by its
  exact name: git's own lookup also tries a tag of that name, and a pushed tag named
  `refs/remotes/origin/HEAD` stood in for the default branch of a clone whose remote has another
  name. While git rebases that branch, the commit it is rebased onto is read in its place, because
  the branch still names the commits that the rebase replaces. While a merge is open, `MERGE_HEAD`
  is read too: its commits are in the history as soon as the merge is committed, and before that it
  can still be aborted. The default branch is read beside
  HEAD so that a branch forked before a member was removed - a pull request checked out to review -
  does not pass with the older roster; other branches are not read, so a newer roster waiting on an
  unmerged branch does not block the default branch for every clone that fetched it. A checked-out
  roster with a lower version is rejected as a downgrade with an explicit error naming the higher
  version it saw. This is the one check that can be unavailable: outside a repository, or in a
  shallow repository whose history refuses nothing, BitFort reports that it is not enforced, and
  `verify --strict` fails. Git is asked from the nearest folder that holds a `.git`, so a bare
  repository committed into the project folder is never taken for the repository. A `.git` that git
  will not read (one another user owns, or one that names no repository) is not "outside a
  repository": every command that asks git about the repository (every one that verifies a roster,
  and `status`, `scan --staged`, `hook install`, `resolve` and `init`) refuses there, names the
  repository and git's reason, and for another user's repository names the fix, `git config --global
  --add safe.directory <path>`, with a caution: add it only for a repository that the user or their
  CI created, because git runs commands that a repository's config names, and git gives the same
  advice for a `.git` that someone else put in a folder above the project (`/tmp/.git`).  The
  history read is the commits as they were made. Every git call
  turns replace refs off and passes git no `GIT_*` variable but an allowlist (commit author and
  committer, and lazy-fetch authentication), since one variable after another
  (`GIT_REPLACE_REF_BASE`, `GIT_GRAFT_FILE`, `GIT_SHALLOW_FILE`, `GIT_NO_LAZY_FETCH`,
  `GIT_REFERENCE_BACKEND`, ...) hid a committed version from a process whose environment an attacker
  could set. Every git call also sets `safe.bareRepository=explicit`: a repository can commit the
  files of a bare repository (`HEAD`, `objects/`, `refs/`) into a folder, and git run there would
  take that folder as the repository and run the command its `config` names (`core.fsmonitor`). Git
  before 2.38 ignores the setting. The revisions and the rosters they wrote come from plumbing (`git
  rev-list`, `git diff-tree`), not `git log`, which reads the user's `log.*` settings: with
  `log.follow`, pushed commits that rename a decoy onto the roster ended the history at the rename.
  Each roster is read by its object id, never by its path, since a committed path git cannot be
  asked about by name (one with a newline in it) failed every command for good. A deletion and a
  submodule entry are not rosters and are skipped; a roster blob the history names and the clone
  cannot read (a partial clone that cannot fetch it) is an error, not a lower ceiling. What the
  walks find is kept in the repository's git directory (`bitfort/history`), because reading every
  path of a long history is slow (12 s for 83,000 commits) and what a walk finds depends only on the
  commits it starts from, the `shallow` file and `info/grafts`: a later run with the same ones
  reads the kept result, and one whose tips moved walks only the commits that are new to it and
  drops the files of commits the tips no longer reach. Which ones those are is decided from the
  whole history of the tips: whoever pushes chooses the commit dates, and behind commits dated
  before their parents `git rev-list A --not B` can list commits that B reaches. The vault's history (§4.4) is kept the same
  way, walked from the commit HEAD named when the run began, never from `HEAD` itself, which a
  checkout can move during the walk; it is read again unless HEAD moved on to a commit whose
  history holds the old one and git lists no commit between them as changing the vault. Every
  commit between them then holds the old HEAD's file, so a listing from the new HEAD differs at
  most by such commits, which change no answer. The rosters of the committed chains
  are kept once each, since every chain repeats the ones before it. A record that does not read back
  with its SHA-256 is ignored, one larger than 16 MiB is not written (anyone who can push can commit files at as
  many paths as they like), and where the git directory cannot be written each run walks, as
  before. For the same reason git gets those paths on stdin or in several runs, never as one list of
  arguments, which a system limits: with some 13,000 copies of the project in one commit, every
  command failed on macOS, for good. The reads still take time for each path: 2 s for 8,000 and 13 s
  for 40,000 on an M-series Mac.
  The git directory is the one place a commit or a push cannot write, and whoever can write it can
  already make git run any command through `.git/config`. A first walk of a long history is cut
  into ranges along HEAD's first-parent line, read several at a time; git decides for each commit
  from that commit and its parents, so the ranges find what one walk finds.
- **`env` must match** the directory the roster lives in (`environments/<env>/keys.json`); a
  mismatch is rejected (prevents copying a dev roster over prod). **`project_id` must match**
  `config.toml`.

### 4.4 `vault.enc`
An **ASCII-armored** `age` file (armored so Git renders line-level diffs and can surface merge
conflicts as text; see §4.5) encrypted to every `enc_pubkey` in the roster of the same
environment. Plaintext payload before encryption is JCS-canonical JSON:
```json
{
  "schema_version": 3,
  "project_id": "b3f1c2...",
  "env": "development",
  "roster_version": 7,
  "roster_digest": "hex(SHA-256(signing bytes of roster v7))",
  "vars": { "DATABASE_URL": "postgres://...", "API_KEY": "..." },
  "written_at": "2026-09-05T00:00:00Z",
  "signatures": [
    { "signer": "alice", "sign_pubkey": "ed25519:MCowBQ...", "signature": "base64(...)" },
    { "signer": "alice", "sign_pubkey": "slh-dsa-sha2-128s:q83v...", "signature": "base64(...)" }
  ]
}
```
`age` produces one recipient stanza per key; adding/removing a member changes only the stanzas,
keeping diffs reviewable. Re-encryption is required whenever the roster or any value changes.

**The payload is signed, and the signature is inside the ciphertext.** Encryption authenticates
nothing here: every `enc_pubkey` is public and committed, so anyone with repo write access can
encrypt a file to the whole roster and overwrite `vault.enc` with it. That forgery decrypts
cleanly, and `run` would inject its values - `LD_PRELOAD`, `NODE_OPTIONS` - into whatever the
build starts. Sign-then-encrypt closes it, and putting the signature in the payload rather than a
sibling file means a vault without one is not representable.

- **Signing bytes**: JCS of `{schema_version, project_id, env, roster_version, roster_digest, vars,
  written_at}` (the object without `signatures`), prefixed with the domain tag
  `"bitfort-vault-v1\n"`. `signatures` has the form and the rules of the roster's (§4.3). A payload
  of schema 1 or 2 has one Ed25519 signature, in the field `signature`, and one of schema 1 has no
  `roster_digest`, in the object or in the signing bytes; §4.6 says where one is still read.
- **The schema follows the roster.** A vault written for a roster of schema 3 has schema 3, and one
  written for an older roster has schema 2, or schema 1 where §4.6 still reads it. Any other pair is
  refused, by `rotate` too, so an Ed25519 signature alone never gives a value to a reader of an
  upgraded environment, with or without git. Only `rotate --upgrade` reads a vault of schema 2 beside
  a roster of schema 3, to finish its own work, and `resolve`, as a common ancestor only (§4.6).
- **Every read verifies**, and refuses: both signatures must verify, the keys must be those of one
  member of the roster the payload was **written for**, and `env` and `project_id` must
  match the environment the file was loaded from. `signer` is a display name outside
  the signed bytes, so callers resolve the author from the roster, never from that field.
- **Which roster that is** follows `roster_version`: `keys.json` when the payload names it,
  otherwise the link `chain.json` holds for the version it names. Checking every vault against
  today's `keys.json` would be wrong, not stricter. A vault written before a membership change
  was signed by a member of the roster of that moment - possibly the member that change removed,
  which is exactly what a crash between the roster write and the vault write leaves (§5.2) - and
  refusing it as a forgery would leave the environment with no repair, `rotate` included, since
  `rotate` has to read the file to re-sign it. Staleness is a separate question, answered by the
  drift rules below. A payload naming a version neither file holds is checked against `keys.json`
  and refused on drift.
- **`roster_digest` must be the digest of that roster.** A version does not name one roster: two
  branches can each hold a roster v5, one that removed a member and one that did not. With the
  version alone, anyone who could push could copy the vault of the first branch beside the roster of
  the second. The signer was in both, and with one number of members in both the audience matched,
  so the vault opened there, and the next `set` or `rotate` encrypted it to the removed member. A
  payload naming a version neither file holds has no roster to compare with, and is refused on
  drift.
- **Only a member may write one**: encryption requires an identity listed in the roster.
- **The audience must be the roster.** A vault must carry exactly as many recipient stanzas as
  the roster it was written for has members, or it is refused. A member is authorized to write
  the vault; that does not license them to choose who else can read it, and a signature says who
  wrote a file, not who can open it. Only the *size* of the audience is checkable: a stanza
  carries an encapsulated key, not the recipient's public key, so which keys can open the file is
  not recoverable from it. Every stanza counts except the randomly tagged `*-grease` decoy every
  age header carries: `age` ignores a recipient type it does not know rather than refusing the
  file, so counting only `mlkem768x25519` would let an `X25519` or `ssh-ed25519` stanza smuggle
  in a reader. This binary has no code for X25519-only keys and skips an `X25519` stanza; Go
  `age` opens it. The
  check is skipped only for a payload naming a version this environment has no record of, where
  there is no member count to compare against.
- **A listed member's seat is checked from the other side.** When the current roster lists the
  reading identity and the ciphertext has no stanza it can open, the vault is refused as not
  addressed to that member. It is not reported as a missing seat, which `status` and `verify`
  call healthy: the roster says the seat exists, so the file was replaced (anyone can encrypt to
  a roster's public keys) or it predates the member's admission. A missing seat is reported
  only for an identity the roster does not list. A merge reads its common ancestor the same way
  and only degrades on this state, since an ancestor written before the member joined is
  history.
- `roster_version` names the roster the payload was written for, and the two directions of drift
  are not treated alike:
  - **Vault behind `keys.json`** is refused everywhere except `bitfort rotate`, and at the first roster
    of schema 3 except `bitfort rotate --upgrade` (§4.6). Two states look
    like this. An old payload stays validly signed for ever, so restoring the file from before a
    `member rm` would hand back exactly what that member knew; and it is what a crash inside a
    membership change leaves, because the roster is published before the vault (§5.2). `rotate`
    reads it because re-signing it against the current roster is both what that command exists
    to do and the repair for the interrupted change; it warns before it does.
  - **Vault ahead of `keys.json`** is refused by every command, reads included. No write path
    produces it: `keys.json` is not the newest roster this environment has had, so it was rolled
    back, checked out at an older revision, or substituted. That is a roster downgrade, which
    the anti-rollback ceiling exists to catch and cannot outside a git repository or in a
    shallow clone - and a vault stamped for a version `keys.json` does not have is the only
    local evidence left of it. Reading would serve values against a roster that may still list a
    member the newer one removed, and re-encrypting would make that roster the live one. The
    repair is to check out `.bitfort` whole at one revision, never `rotate`, which re-encrypts to
    the roster on disk.
  - **`resolve`** applies the same rule to *both* sides of a conflict before merging. Its output
    is re-signed at the current version, so an accepted side becomes a vault every later read
    trusts: it is the laundering path around every other refusal, and it is closed. A side
    that repeats an older version (above) is refused too, read against the history of HEAD and
    of the other commit being merged, `MERGE_HEAD`, `REBASE_HEAD` or `CHERRY_PICK_HEAD`,
    the parent of `REVERT_HEAD`, or those that `git merge --squash` lists in `SQUASH_MSG`.
- **An older vault under the same roster version** verifies: it is authentic and written for the
  current roster. Git is the witness for it, as it is for `keys.json` (§4.3): a `vault.enc` that
  repeats a version that a later commit in HEAD's history replaced is refused by every read
  and write, and `verify` and `status` report it, with or without an identity: the version is
  the hash of the age file inside the armor, which needs no key to read, so a CI gate with no
  identity, or one with no seat, sees it too. A later commit replaces a version only by holding
  one that no ancestor of the commit holding the older version held, so a commit that put an
  older file back replaces nothing, and restoring the version it undid reads again. The ancestors
  are those of the commit holding the older version, fixed once it is made, never those of the
  later commit, which a merge can give any line it likes: a line that never held the older
  version (an orphan branch, or one forked before it) can hold a copy of the rotated vault, taken
  from the pull request before it merges, and be merged with `-s ours`, which changes nothing;
  the rotation, squash- or rebase-merged after it, would then hold a version an ancestor of it
  held and replace nothing, and the leaked vault put back after it would pass. So a merge that
  leaves a line's version out replaces that version, and the version committed later is refused,
  a copy of the rotated vault merged that way included: after such a merge the rotation itself is
  refused, with no version to restore, until `rotate` re-signs it. The file ends at a commit that
  holds no vault at its path, and what is written there later is another file: a version held
  before that commit is not held before the later one. Else the vault moved to another folder
  first, so that its path holds nothing when the merge leaves the line's copy out, makes the older
  vault written back at the path after the merge one that the rotated vault came before. A version
  is never named as the one to restore when every commit that holds the refused one descends from
  a commit that holds it: it is older, though it can pass. Nor is a vault of schema 2 (§4.6) named
  when it is not one of this environment, or its author is no longer a member; seeing that takes an
  identity that can open it. A `set` never writes the same version
  twice (each encryption is fresh), so ordinary use never repeats a version; a `git revert` of a
  secret change does, and is refused too, since the commit that put the file back says nothing
  about who chose it. The commit graph decides, not commit dates or first parents, which the
  committer controls. A version is the age file inside the armor, never the file's text: the
  parser reads a reformatted copy of an older file (other line endings, white space after the end
  line) as that file, and a committed `.gitattributes` can make git store the old file converted,
  under a blob id no other commit holds; a committed file that is not a vault (age armor around an
  age file) holds no version, so it replaces the version before it, as a deletion does: a vault
  stored converted would otherwise hide that version, and the older file put back after it would
  pass. Conflict markers committed by mistake therefore make the version before them read as
  replaced until `rotate` re-signs it. Only HEAD's history is read: a branch forked before a value
  changed holds the older file as its newest. History is read at the path as git spells it, which
  is not always the path built from the project folder: git composes the Unicode of a file name in
  the arguments it is given but not in what `cat-file --batch` reads, so a project folder with a
  decomposed name (macOS) read as having no history. Where git ignores case, a vault the index
  tracks under a path that differs from the one built from the project folder in case, in any
  component (a case-only rename of the file or of a folder above it), while exactly that path
  finds nothing, is refused as a roster failure by every command, with the `git mv` that renames
  it back: history is read at the exact name, so a vault recorded at another one would escape.
  History is read at every path the project was committed at, as the roster ceiling reads
  `keys.json` (§4.3): the `vault.enc` beside each committed `keys.json` whose roster names this
  project and environment, at any path, in the repository that holds the project and in each one
  that holds it as a submodule. A version is new only if no ancestor of the commit holding the
  older version held it where the file was in that ancestor: at the same path, or where a move
  took it from. A copy in another folder is
  another file, so a copy of a rotated vault committed before the rotation does not make the
  rotation a version put back. A replacement at any of these paths counts: a version replaced
  in the folder the project was in is not new in the folder it moved to, or in a submodule put
  in its place, and a copy removed counts as a replacement of the version it held. A commit that
  holds no vault at a path, and holds at another path a version that its parent held at the
  first or did not hold at the second, moved the folder (a rename, or the removal of one of two
  copies): the history goes on at the new path, and the commit is judged there as a change in
  place is. So an older vault put back in the commit that moves the folder is refused, and the
  version that commit undid can be restored: the refusal names it, with the `git cat-file blob`
  command that writes it from the old path to the new one (`git checkout` of a commit that
  holds the file at another path would fail). Two honest histories read as a replacement, and
  `rotate` is their repair: a project folder made into a submodule, since the repository around
  it shows the vault removed and the submodule's history starts with a copy; and a version that a
  merge took from a branch forked before the main line's version (`git checkout --theirs`, not
  `bitfort resolve`), restored after that main line version was put back, since the branch never
  held the version put back, so the commit that put it back reads as a change of the branch's
  version. What a commit holds at
  each path is read from its tree, and each file by its blob id, as the roster ceiling reads its
  files: a commit chooses its paths, and git cannot be asked about one with a newline in it by
  name (`cat-file --batch` reads a newline as the end of a request). These queries run with
  `core.precomposeunicode` off, and so does the restore command for a path that is not ASCII:
  git on macOS composes the Unicode of an argument, and a commit made elsewhere can hold a name
  decomposed, which the composed path does not match.
  A copy of `.bitfort/` that someone commits in another folder holds the versions of the folder
  it copies, and bitfort run in that folder finds the copy first. Every command refuses while a
  repository that holds the project (its own, or one that holds it as a submodule) tracks another
  `.bitfort/config.toml`, under any name that a disk which ignores case opens as that one, with
  the same project id; both folders refuse, since which one is the copy is not something to
  guess, and the message names both. Removing one with `git rm -r` is the repair. There a link is
  followed only to a file in the work tree being read, so a committed link cannot lead the read to
  `/dev/fd/0`, which macOS opens as the command's own input, or to a file whose read never ends; a
  copy whose `config.toml` leads out of the tree is not looked at. Every `config.toml` that BitFort
  reads, the project's own included, must be a regular file of at most 64 KiB. A copy of
  `keys.json` and `vault.enc` with no `config.toml` is not refused: it is no project, so every
  command run in its folder stops on the missing `config.toml`, and its vault is read as one more
  path of the project's history. Such a copy is also a way to move the vault out of sight (below).
  `rotate` re-signs a repeated version with a warning, the repair when that older version is the
  one wanted. Not seen: versions that HEAD's history does not hold, from a branch never merged
  into HEAD (squash and rebase merges leave a pull request's earlier versions on its ref, out of
  HEAD's history); a vault moved out of sight, since the history follows the file across a move:
  a pusher who moves the older vault into another folder (a copy of the environment folder, or a
  folder no `keys.json` of the project was ever committed in, which is never read) can have the
  rotation land on another line of the file, or in that folder, where a merge follows the move,
  then move the older vault back, and no rule that reads only the tree and its history tells such a
  move from a folder the project really moved to, or from another project made later in the folder
  it left. In such a history the refusal of the rotated vault can also name the older vault as the
  one to restore: a pusher who commits a copy of the rotated vault on a line that never held the
  older one makes the rotated vault no longer later than the older one for every commit that
  holds it, and the history then reads exactly as an honest one in which the older vault was put
  back, with the two versions swapped. Old values a member re-signs are not seen either, since a
  member may write any values. Anyone
  can encrypt to the roster's public keys, so a non-member can also commit a new age file: every
  read refuses it as unsigned, and it makes the version before it look replaced until `rotate`
  re-signs that version.
- **An older payload encrypted again is refused by a read that opens the vault.** Any holder of a
  decryption key can make such a file, a read-only agent included (§7.2), and no commit holds it.
  So a read that opens the vault also opens the committed versions with the same key, and takes
  versions that hold the same signed payload (the same signed bytes, signing key and signature
  bytes) as one version, which the replay rules above then judge. In schema 3 the key and the
  signature are the SLH-DSA ones alone: whoever forges Ed25519 can sign the same payload again, and
  with those bytes in the comparison the old payload would read as a new one. The read has no early end:
  whoever commits the replayed file chooses what is committed before it, so a vault of an older
  roster does not stop it. Nor is a version skipped for the number of keys it is encrypted to: a
  payload names only the version of its roster, and two branches can each sign a roster of one
  version with other members, where a merge that keeps one leaves the other's vault in the
  history. A version that the key does not open cannot be compared, so a member of the kept roster
  alone does not see that case; a member of both does. The history cache keeps the hashes of the
  encrypted files compared, their blob ids, which of them hold one payload, and the hash of the
  public key that opened them. It never keeps a signature or a hash of a payload: with
  either, whoever reads the git directory could test guesses of a secret.
  A read with no identity, or with one that holds no seat, cannot compare payloads: `verify` and
  `status` say so, and `verify --strict` still passes there (§5.5). For the same reason, once such
  a file is committed and the version it displaced is restored, a check with no identity reads the
  restored one as replaced until `rotate` re-signs it; the refusal gives both steps.
  `written_at` has whole seconds, so a writer dates a vault after the one it read, by up to a
  minute past its clock: otherwise `set` and `unset` in one second would sign one payload twice.
  Two writes of the same values that start from different vaults in one second can still do so,
  and `rotate` is the repair.
- The file stays a plain `age` document, so `age -d -i <key> vault.enc` remains the break-glass
  path when BitFort itself refuses to open it. It needs an `age` that reads post-quantum keys:
  Go `age` 1.3.0 or later, or the `age` crate 0.13.0 or later.

**Name encoding.** Every name in `vars` must be an environment variable name
(`[A-Za-z_][A-Za-z0-9_]*`), checked at the one boundary secrets enter through: `set`, the merge
`resolve` writes back, and decrypt. `run` injects these names into a child's environment and
`export` renders them into shell and dotenv text, so a name that is not a name is a command in
disguise (§6). A name that also decides how a process runs - `PATH`, `LD_*`, ... - is valid but
refused separately (§7).

**Value encoding.** Values are UTF-8 strings and may be multiline (certs, JSON blobs). Non-UTF-8
values are rejected in v1 (env vars are strings). A NUL is refused as well, and on the write side
only: NUL terminates a C string, so a value carrying one makes `Command::env` refuse and *every*
later `run` for that environment fail to spawn anything at all, not just that one variable. The
refusal is where the vault is written, the same asymmetry the process-control names use - a vault
that already holds one still decrypts, so `list` and `status` can show what to remove. BitFort
warns above a soft per-value size limit (default 512 KiB) since oversized env vars can exceed OS
`ARG_MAX`/env limits at spawn time.

### 4.5 Concurrent edits, merges, and conflicts

Two branches editing the same environment will conflict, and the files are not hand-mergeable in
the usual sense. The v1 stance:

- **Vault is armored age**, so a conflict shows up as a normal (if opaque) Git text conflict
  rather than a binary blob. The resolution is not to hand-edit the ciphertext: run
  `bitfort resolve --env <name>`, which takes *both* sides, decrypts each with your identity,
  three-way-merges the `vars` maps (conflicting keys reported for manual choice), and re-encrypts
  a single clean vault. Document "after a rebase/merge touching a vault, run `bitfort resolve`."
- **All three merge inputs come from git's index, and from nowhere else.** They are index stages 1
  (the common ancestor), 2 (ours) and 3 (theirs), which git computed from the two commits and
  keeps while the path is unmerged. The conflict markers in the working file are **not** an input,
  and the ancestor a `diff3`/`zdiff3` conflict writes into the file is dropped with them. Those
  bytes are ordinary file content: whoever can write `vault.enc` would be choosing what the merge
  sees. That matters most for the ancestor, which decides per key which side wins - a chosen one
  flips a side silently and turns the deletion rule back off for any key - but it is the same
  objection for the two sides. Each input is authenticated as any other vault read is (§4.4).
- **So `resolve` settles the conflict git has, and refuses when git has none.** The four shapes
  git can report, and the answer to each:
  - stages 1, 2, 3 - an ordinary content conflict; merge three-way.
  - stages 2 and 3 only - an add/add conflict: the merge base commit does not hold the vault, so
    git has no ancestor version. This is **not** a safe state, and reading it as "both branches
    created the vault, so nothing can have been deleted" is the trap. Any branch taken before the
    vault existed produces this shape, and its side may still carry a vault restored from history.
    The merge is two-way, and `resolve` warns.
  - stage 1 with one side - a branch deleted `vault.enc`. There are not two versions to merge, so
    `resolve` says which branch dropped it and leaves the choice to the user.
  - no unmerged entry - nothing to resolve. If the file carries conflict markers anyway, the merge
    state was dropped (`git add` on the path, or a committed merge) or never came from a merge;
    `resolve` refuses and names `git checkout --merge -- <path>`, which restores all three inputs.
- **A merge can be open with no conflict markers in the file.** Where git does not merge the vault
  as text, it keeps our side in the working tree and only the index says that the path is
  unmerged. The file decrypts, and holds none of the other side's changes. So a vault whose index
  entry holds stages 2 and 3, and whose content is one of the two unchanged (line endings set
  aside), counts as not merged: `resolve` merges it, and every command that reads the vault
  refuses it. Any other content was written after the merge stopped, by `resolve` or by a later
  `set`, and `resolve` leaves it alone. `git add` ends the merge, so a side taken on purpose
  is staged. The check is for the vault only, and is part of the read that needs a key: with no
  identity, `verify` and `status` report a vault that is locked.
- **A merge can be open on the vault at another path.** One side moved the project folder and wrote
  the vault, the other wrote the vault in the old folder. A vault written again shares no text with
  the one before, so git sees no rename: it leaves the first side's vault in the new folder with no
  conflict, and stops on the old path. So every read that opens the vault, and `resolve`, refuses
  while the index has an unmerged `vault.enc` of this environment at another path where this project
  was committed. A conflict of another project in the repository does not count. `resolve` does not
  merge across two paths: when both sides have the folder in one place, the ordinary conflict
  follows. The paths come from the history, so a shallow clone cannot tell this state from a conflict
  of another project. There the commands that open a vault, `verify` and `status` warn when the
  index has an unmerged `vault.enc` of an environment of this name at another path, and do not refuse.
- **A `merge` attribute on `keys.json`, `chain.json` or `vault.enc` is refused by every command**,
  unless it asks for the text merge that is git's default. `-merge`, which `binary` includes, and
  `merge=binary` cause the state above, and a developer who stages the file and commits brings back
  each secret that the other side rotated or removed, in a vault that is new and validly signed.
  `merge=union` joins the lines of both files, and `merge=<driver>` does what the git config of
  each clone says: `merge.ours.driver=true` keeps our side and reports no conflict. The rule is
  looked up as the converting attributes are (§4.3), so CI refuses it too. `merge.default=binary` in
  the git config does the same with no attribute, and only the check above sees it.
- **Not seen: a merge commit that already holds one side.** History does not say whether a person
  chose that side, so no command refuses it. After a merge rule is removed, the values need a
  check.
- **The ancestor's `roster_version` is not policed the way a side's is.** An ancestor is expected
  to predate a membership change, and it contributes no value to the output - every value the
  merge keeps comes from one of the two sides. An ancestor *newer* than the roster is still
  refused, since no real merge produces one. An ancestor this identity cannot read, or one holding
  a name today's rules reject, degrades the merge to a two-way union with a warning rather than
  stopping it.
- **`resolve` names every secret the merge added, changed or removed**, because a three-way
  merge is only as good as its ancestor and the ancestor follows from the branch point, which
  whoever pushes chooses. Branching before a secret was first set makes the other side read as
  *adding* it: an ordinary merge, no conflict, no warning, and no way for the tool to tell it from
  a teammate adding that name. A key both sides hold can come back with another value, so a
  changed value is named too. Counts alone read as success, so the names are what the person who
  withdrew a secret needs to see. Values are never printed.
- **A side cherry-picked from a version a later commit replaced is refused.** Change the vault
  on `main`, cherry-pick that commit to `release`, change the vault on `main` again, then merge
  `release` into `main`: the cherry-picked side repeats the first change's version, which the
  later commit replaced, so `resolve` refuses it as it refuses any repeated version. Accepting
  such a side is not safe, since a branch taken after the later change can put the older file
  back and look the same. Restoring the newer version as the message says, then staging and
  committing it, completes the merge correctly.
- **Two rosters that follow the same one: the first one committed counts.** Every maintainer of v7
  can sign a v8, so two can exist: two maintainers changed the members at the same time, or a
  maintainer removed in v8 signed another v8 from v7 and committed it over the team's. Every
  signature in both is good, and neither the keys nor the version say which is the team's: a roster
  signed for a pull request that was abandoned is another v8 by an honest maintainer, a removed
  maintainer can leave the others out of theirs, and the line from it can be longer or shorter than
  the team's. So every path that verifies a roster compares each roster of its line, from v1 to the
  one in `keys.json`, with every other one in history that a maintainer of the same predecessor
  signed (at v1, the holder of an anchor that this project has had: the present one, or the older
  one that it replaced, §4.6), in any committed `keys.json` or `chain.json` of the environment:
  - The one in the line came first when each commit that holds the other has an ancestor that holds
    it. Then the other changes nothing, and no roster that follows it raises the ceiling (§4.3).
  - The other came first: the line is refused, and the message names the commit that holds the first
    one. `git revert` of the later one takes it out. Its vault counts as a newer version in the
    vault's history (§4.4), so the restored vault is refused until `rotate`.
  - Neither came first, because a merge joined the two lines, or one commit holds both: both are
    refused. Git cannot tell which side of a merge is the team's, since whoever pushes chooses the
    order of the parents and the dates, and a revert leaves both in history. The way out of an
    unpushed change is to take the remote's branch and make the change again. For a pushed merge it
    is to reset the branch to the commit before the merge and force-push. A removed maintainer who
    can still push can cause this state, so remove their push access too.
  - The same change made on two branches gives two rosters, because `signed_at` differs. (In schema
    1 that held for an addition, and for a removal by two maintainers.) So make it on one branch, and
    carry it to the other one: there, `git checkout <branch> -- <file>` for `keys.json` and
    `chain.json` of the environment, then `bitfort rotate`, and commit. That branch keeps its own
    secrets, and both hold the same roster, so a later merge has only the vault to merge. It needs a
    branch with no member change of its own. A `git cherry-pick` of the commit works only where both
    branches have the same vault: `resolve` refuses our side, which is written for the older roster.

  While a merge that would join two such rosters is open, every command refuses already and names the
  way out below. The commit that a rebase or a cherry-pick replays, and those that a squash joins,
  never become part of the history, so only `resolve` compares their rosters: it would encrypt the
  secrets of that commit to the members of the roster in `keys.json`, one whom that commit removed
  included, and no later check could see it. The other commands do not, or they would refuse the
  rebase that is the way out. `resolve` merges only when the other side of the vault is in the tree
  of a commit that git names. `git stash pop`, `git am`, `git cherry-pick --no-commit` and
  `git checkout --merge` leave a conflict and name none, so nothing shows the roster that side was
  written for.

  The order is that of the commit graph, never of dates. It is read in each repository whose history
  is full; a shallow one can have cut the first of the two, so it is not judged there, the
  anti-rollback guard reports it, and `--strict` fails. A copy that no maintainer of the predecessor
  signed counts for neither side, or anyone who can push could commit one early. An environment
  whose folder was removed and that `env add` made again starts from another v1, and is refused for
  the same reason: give it another name. Not seen: a history rewritten to leave out the first
  roster, in a fresh clone (§5.1).
- **A membership change that meets another change in a merge is redone on a rebase, never
  merged.** Two rosters at one version usually leave git conflict markers in `keys.json`, and a
  signed roster cannot be merged line by line; every command names the file and the way out instead of
  a parse error. A vault side written for an older roster is the other case (`resolve` refuses
  it): a merge commit keeps that commit as a parent, so a push publishes its vault to every
  member of the roster it was written for, a removed one included. The way out is the same for
  both: abort the merge, pull with `--rebase`, take the remote's side of the environment folder
  (`git checkout HEAD -- <folder>` in a rebase; `--ours` would take only the files that
  conflict), and repeat the local `set` or `member` change on it. The rebase replays the local
  commit, so the one written for the older roster never reaches the remote.
- A future `.gitattributes` entry will mark the vault/roster paths so a custom merge driver can be
  slotted in without changing the format. Not written yet - `init` writes only `.gitignore` - and
  the refusal of `merge` attributes has to admit that driver first.

### 4.6 Format compatibility

Each file carries a `schema_version`. A build refuses a file with a higher one than it knows. A
change to an on-disk format follows these rules:

1. **A new build reads the previous format**, so a project keeps working after the upgrade.
2. **The next write saves the new format.** Nothing converts a file without a write. Schema 3 of the
   roster is the exception: one command writes it (below).
3. **Where the previous format is weaker, the new build refuses it once the history holds the new
   one.** Without this rule, whoever can push could put the previous format back, and the new one
   would protect nothing.
4. **The previous build need not read the new format.** It refuses the file by its
   `schema_version`, or as one with an unknown field (0.3.1 and older). So every member of a team,
   and every CI job, upgrades together.
5. **A signed roster of a schema that the build does not know counts in the history checks**
   (0.6.0). Without this rule, a build that was not upgraded passes over the newer rosters, and
   accepts an older one that someone puts back, or one that a removed maintainer signs.

Rule 5 reads such a roster as a JSON object, and takes `schema_version`, `project_id`, `env`,
`roster_version`, `prev_digest` and `signatures` from one parse of it. Its signing bytes are the
object without `signatures`, as §4.3 says, and its digest is their SHA-256. Then it counts as any
other roster of the project and environment does:

- toward the highest version, when a maintainer of the roster being verified signed it (§4.3);
- as the next roster, when it also pins the digest of the roster being verified (§4.3);
- as a competitor, when it pins the digest of an earlier roster of the verified line and a maintainer
  of that roster signed it. The order of the commits then decides (§4.5). A removed maintainer
  chooses the maintainers of the roster they sign, so the signature of a maintainer of the verified
  roster alone is not enough to see the team's;
- as a competitor at version 1, when its `prev_digest` is `null` and the anchor holder signed it: the
  signing key is that of the maintainer in the verified version 1 whose keys give the trust
  anchor. The order of the commits decides here too. Without this, an anchor holder who was removed
  from an environment could replace all of it.

The rosters in a `chain.json` are read one at a time, whatever the schema of the file or of another
roster in it is, so one that the build knows still counts beside one that it does not know. Where a
check refuses because of a roster of an unknown schema, the message names the commit, the file and
the signer, gives the way out that the same refusal has for a known schema, and says that this build
is older than the roster: a newer build refuses the same files. The name of the signer comes from the
verified line, by the signing key, never from `signatures`, where whoever pushes chooses it.

A file in the history stays there after a revert, so an unsigned one must not count: whoever can push
could stop every command for good with one commit. A roster that no such maintainer signed is passed
over, and a removed maintainer's that came later changes nothing (§4.5). A present maintainer can
stop the commands with a roster that is signed and then taken out, as with one of a known schema. So
can a removed maintainer who can still push, with a merge that joins the two lines (§4.5). An anchor
holder with another key pair of the same first 64 bits is not seen in a version 1 of an unknown
schema.

Every later roster format therefore keeps these. A format that has to change one of them needs
another way to make older builds refuse.

- The file names `keys.json` and `chain.json`, and their folder `.bitfort/environments/<env>/`.
- The fields that rule 5 reads, with their JSON types, and the list `rosters` in a `chain.json` of any
  schema. That list holds every roster before the present one, whole, from version 1 on.
- A maintainer of the roster before it signs each roster, and the anchor holder signs version 1.
- The signing bytes: RFC 8785 over every field but `signatures`, after the same domain tag.
- At least one entry of `signatures` in the present shape, with Ed25519 and the present form of
  `sign_pubkey`. Rule 5 reads each entry alone and passes over one that it cannot read.
- From schema 3 on, also one entry with SLH-DSA in the present form. Once the verified line has schema
  3, a roster of an unknown schema counts only with both signatures (below).
- SHA-256 over the signing bytes as the digest.

**The vault, schema 2 (0.4.0).** Schema 1 has no `roster_digest` (§4.4), so it is weaker, and rule 3
applies. The history is that of HEAD, as for an older vault put back (§4.4), and in `resolve` that
of the other side too. A command that opens the vault finds the versions of schema 2 among those its
identity can open. Only one written for a roster of the verified line, by a member of it, counts:
anyone who can push can commit another file here, such as the vault of another environment, and it
would refuse the vault of a team that has not written schema 2 yet. Every command refuses, `rotate`
too: it would encrypt the vault to a roster that need not be the one the vault was written for. The
way out is to restore the newer vault from the commit that the message names. A value set with 0.3
after that commit is not in it.

When every member who wrote a schema 2 vault that the identity can open has left, there is no newer
vault to restore: a removed member can write one for the roster they were in. Every command refuses
there too, except `rotate`, which warns and signs the vault. Else that member could refuse the vault
of the team for good.

`resolve` refuses a side of schema 1 where the history of either side holds schema 2. The member
aborts the merge, runs `bitfort rotate` on the branch that holds that side, commits, and merges
again. The refusal says to check first who made the last change to that vault: with no schema 2 on
that branch, `rotate` signs a copied one with no warning. A rebase replays the commit with schema 1
again, so there too the way out is a merge.

Where this does not protect:

- Before the first write of schema 2 in an environment, a copied vault of schema 1 is accepted, as
  before, by `rotate` too. After the upgrade, check who made the last change to the vault, then run
  `bitfort rotate` in each environment and commit. `rotate` names each other environment whose vault
  still has schema 1, of those that the identity can open, and `status` gives this as its next step.
  The other commands say nothing.
- When every member who wrote a schema 2 vault that the identity can open has left, `rotate` accepts
  a copied vault of schema 1, with the warning. Check who made the last change to the vault before
  you commit the result.
- Outside a repository and in a shallow clone, there is no history to read, and with no identity no
  version can be opened. A vault of schema 1 is then not refused.

**The trust anchor, `config.toml` schema 2 (0.5.0).** Schema 1 has the short form of the anchor:
`bf1:` and the first 64 bits of the digest, of which `bf2:` holds 128. It is weaker: whoever can
push, and finds a key pair with the same 64 bits, can replace the project (§5.1). The schema and
the form must agree, so a file cannot claim schema 2 with the short form.

- `rotate` and `env add` write schema 2 (rule 2). They are the two commands that write `config.toml`
  after `init`. The 128-bit value comes from the public keys of the member who signed roster
  version 1, so `rotate` does not need the anchor holder. Both print the value, because a person has
  to publish it, and no other command changes what the team published. So both first verify every
  environment, on disk or in `config.toml`, and refuse when one does not verify or gives another
  128-bit value: the 64 bits alone would accept both. A `rotate` that does not change the anchor
  verifies its own environment only.
- The history of `config.toml` (§5.1) takes the two forms of one anchor for the same project. It is
  that of HEAD, so a branch made before the 128-bit form was committed keeps the short one until it
  is merged or rebased. Once it holds the 128-bit form, a file with the short form is refused (rule 3), whatever the pin, and so
  is another 128-bit anchor with the same first 64 bits. The 128-bit form counts only when the keys
  it stands for signed a committed roster version 1 of the project, in any environment, and no such
  roster of another anchor with the same 64 bits came before theirs in the commit graph (§4.5). The
  anchor holder signed one at `init`. Without these two conditions, a value that someone else commits
  would refuse the real project for good, also after a revert. The way out is to take the two lines
  from the commit that the message names.
- A `BITFORT_ANCHOR` pin of the short form is refused when `config.toml` has the 128-bit one. The
  message does not give the new value, because the pin is there to check it. A 128-bit pin works
  before the move too, and is compared in full with the keys that signed roster version 1, so CI can
  change first.
- Two rosters of version 1 compete (§4.5) when the first 64 bits of their anchors are the same, so an
  anchor that differs only after those does not hide the roster that was committed first.

Where this does not protect: before the 128-bit form is committed, and with no 128-bit pin in a
shallow clone or outside a repository, a short anchor has the strength of its 64 bits.

Ways to stop the commands of a project, with no other anchor accepted:

- Anyone who can push can compute the 128-bit form from the public keys and commit it. After a revert
  the short form is still refused, until someone takes the two lines from that commit. The value is
  the correct one.
- Whoever finds a key pair with the same 64 bits can commit a signed roster version 1 and its anchor.
  When that commit is on a line of history that does not hold the project's first roster, and a merge
  joined the two, neither came first and both are refused. A 128-bit pin with the project id is the
  way out for the anchor, as for two projects begun on two branches (§5.1), and not for the rosters,
  which compete as in §4.5. The same holds in the repository around a submodule that holds the
  project, because that history has no roster of it.
- With such a key pair they can also sign a roster version 1 for an environment name that is not in use
  yet. After a revert, an environment that `env add` makes with that name is refused, because its
  roster came later (§4.5). Another name works.

**The roster, schema 2 (0.6.0).** Schema 1 has no `kind`, `signed_at` or `signed_by` (§4.3), so it
cannot show which members are not people, and its signer can be replaced. It is weaker, and rule 3
applies.

- A roster of schema 1 verifies as before, in `keys.json` and in `chain.json`. Its digest does not
  change, so the `prev_digest` of the roster after it and the `roster_digest` of a vault still match.
  Its members show as `unknown`.
- The commands that sign a roster write schema 2 (rule 2): `member add`, `member rm` and
  `member mark` sign the next one, and `init` and `env add` the first one of an environment (§5.2
  says with which kind). The members of a roster of schema 1 become `unknown` in the next one. The
  command does not ask for their kinds, so an urgent `member rm` does not wait. `rotate` signs no
  roster, so it converts none.
- `chain.json` keeps its own schema 1. The rosters in it can have both schemas.
- A roster with a lower `schema_version` than the one before it is refused (rule 3), and so is
  `schema_version` 0. The check is part of verifying one roster against its predecessor, so it needs
  no git, and in the history such a roster is no competitor and no next roster. It still counts toward
  the highest version when a maintainer of the roster being verified signed it. It guarantees that
  every roster after the first one of schema 2 has a `kind` for each member. It stops almost no
  attack: only a maintainer can sign such a roster, and a maintainer can sign a false `kind` in
  schema 2 as well. Two other checks do the protecting: an older roster put back is a lower version,
  which anti-rollback refuses (§4.3), and one that a removed maintainer signs is a competitor
  (§4.5).
- The invite changes with it: `bfinvite2:` holds the `kind`, and `bfinvite1:` does not. A build of
  0.6 reads both and writes the second. 0.5 and older refuse a `bfinvite2:` invite.

Where this does not protect:

- A maintainer can sign any kind for any member, a false one included.
- A build of 0.5 or older refuses a `keys.json` of schema 2, but its history checks pass over one,
  because it cannot read it. When someone puts back the last roster of schema 1, that build does not
  refuse it as a downgrade, and a member removed since then is on it again: that member can sign a
  vault for it, and the old build gives out its values. A maintainer removed since then can also sign
  another roster from the last one of schema 1, and that build does not see that the team's came
  first. In an environment that 0.6 made, a removed anchor holder can do the same from version 1.
  `verify --strict` of that build passes all of these. Rule 5 closes this from 0.6.0 on, not in the
  builds before it. So every member and every CI job upgrades before the first roster of schema 2 is
  committed.
- A build of 0.5 or older also does not see a roster of schema 2 that a maintainer commits before the
  team upgrades, at any path. When that maintainer is removed later with such a build, their roster
  came first (§4.5), and 0.6 refuses the team's. When that person then pushes their own files over the
  team's, 0.6 accepts them, `verify --strict` included, and gives out the values in their vault. The
  history shows that their roster came first, and nothing in it shows that the team did not see it. So
  run `verify --strict` of 0.6 in each environment before you remove a maintainer, and before the first
  member change with 0.6, and compare the name, the role and the key fingerprint of each member in
  `member list` with the ones that the team expects. The names alone show nothing: whoever signs a
  roster chooses them. Nor does the mark of the own entry (`you`), which compares only the encryption
  key, and that one is public. The way out is to take that commit out of the history and force-push.
  `git revert` does not help.

**Two signatures: roster 3, vault 3 and `config.toml` 3 (0.7.0).** The older schemas have Ed25519 only,
so they are weaker, and rule 3 applies. The three change together, in one act of one person:
`bitfort rotate --upgrade`.

*Why not the next write.* Version 1 of an existing project has no post-quantum key, so nothing in it
can vouch for one. If any maintainer could sign the first roster of schema 3 while the anchor named
the signer of version 1, the new anchor would prove nothing: whoever forges Ed25519 copies the three
public keys of the anchor holder, signs the older rosters again, and signs the first one of schema 3
with a post-quantum key of their own under the name of another maintainer. So the anchor names the
person who signs the first roster of schema 3 (§5.1), that person is the same one in every environment,
and a `set` by somebody else cannot decide who it is.

*What the command does.*

1. It verifies every environment, on disk or in `config.toml`, and opens each vault. Before it writes
   anything, it refuses:
   - in a shallow clone, where it cannot see a removed environment; the message names `git fetch
     --unshallow`;
   - when an environment does not verify, except in the two states below that it repairs;
   - when a vault has schema 1 or is behind its roster; the message names `rotate`, and the half-done
     state below is the exception;
   - when the person who runs it is not a maintainer of every environment;
   - when two environments have different two-key anchors at version 1.

   Outside a repository, and before the first commit, it says that there is no history to check. It
   does not need the holder of the old anchor, who can have left.
2. It shows the members of each environment, with name, role and fingerprint, and who wrote each
   vault last, and asks. Off a terminal it needs `--yes`, which answers this question only. It signs
   all of this with the new key, so this is the moment to find a member or a vault that the team did
   not make. When the history holds an environment of the older anchor that the tree does not have
   (below), the question names it and the commit to restore it from, and says what follows without
   it: every clone and every CI job, this clone too, then needs the `BITFORT_ANCHOR` pin that the
   command prints, with the project id. For such an environment, and for one that came with a merge
   (below), the command asks for its name on a terminal, and refuses without one, with `--yes` too.
3. In each environment it signs the next roster in schema 3, with its own `pq_pubkey` and `null` for
   every other member, and writes the vault for it in schema 3.
4. It writes `config.toml` last, with schema 3 and the `bf3:` anchor, and prints the anchor, because a
   person has to publish it and change each `BITFORT_ANCHOR`.

*When it stops half way*, `config.toml` still has the older anchor and the environments verify in
either format. The same person runs it again. It passes over an environment that is done: all three
public keys of the signer of the first roster of schema 3 are those of the person who runs it. The
Ed25519 key alone is not enough, or it would pass over one that a forger signed. Where the crash came
between the roster and the vault, it writes the vault: `keys.json` is at version K, the first of schema
3, this person signed it, and the vault verifies for version K-1. It refuses that repair when the
history holds a vault of schema 3 that counts, and in a shallow clone, because it cannot see one
there. Outside a repository, and before the first commit, it repairs after the same question: no older
copy exists to restore. No other command does it: a forger can sign a vault of schema 2 for a roster
before K.

Until it is finished, `status` and each command that writes say so, and say not to commit. When
somebody commits a half upgrade and cannot finish it, because they left or are not a maintainer
everywhere, no command repairs it: a revert is a downgrade. The way out is a history without that
commit.

*When the anchor has moved.* Two rules use the history, and they ask for different things.

The **`bf3:` anchor is accepted** only when the history of HEAD shows the whole move, in a commit C:

- `config.toml` in C holds the `bf3:` anchor and the same project id.
- C holds every environment of the older anchor that the history of HEAD holds, except one whose every
  commit comes after C. An environment of the older anchor is one with a roster version 1 that the
  holder of that anchor signed for this project, with no competitor before it that the same holder
  signed. So a name that was used twice (§4.5) counts once, with its first version 1. A version 1 that
  the holder of the `bf3:` anchor signed hides no environment: nothing vouches for that person yet, and
  they could sign one early for a name that the team gives to an environment later.
- An environment that moved in an ancestor of C, under the same `bf3:` anchor, counts as moved in C,
  also when C does not hold it any more.
- In C, each of these has a line that starts from that version 1. Its first roster of schema 3, at a
  version K above 1, was signed by the holder of the `bf3:` anchor, and no competitor came before it
  (§4.5).
- Each roster between the two has the signature of a maintainer of the roster before it. A digest does
  not cover the signatures, so anyone can commit a copy of a real roster that nobody signed: each
  question here counts only the commits of copies that have the signatures it asks for. A roster whose
  `env` cannot be the name of an environment counts for nothing.

The **older form is refused** as soon as one commit C holds the `bf3:` anchor and shows this move
for every environment of the older anchor in the history of C itself. There must be at least one.
All of this is judged in the history of C alone: in it, no competitor of the first roster of schema
3 came before that roster, and none has no order with it. Nothing that is committed or merged after
C is read for this rule, so once it refuses the older form, it always does. With one rule for both,
a merge that undoes the move would make the older format valid again: one forged Ed25519 signature
on a branch from before C, and `run` gives out the values of the forger.

**A `BITFORT_ANCHOR` pin with the `bf3:` anchor and the project id takes the place of the first rule**,
which environments must have moved. Every environment in the tree must still verify from that anchor.
This is the way for a project that cannot restore an environment, because nobody is left who is a
maintainer in it, or because somebody pushed it to stop the upgrade. A name that is left behind stays
refused: its version 1 competes (§4.5).

The files in the tree count as a commit after HEAD, so the upgrade works before it is committed. Any
other `bf3:` value in the history counts for nothing, and as the present value it is another project.
Every reader checks this, not only the command that writes, for these reasons:

- A roster version 1 of schema 3 shows no move. Anyone can sign one for a name that is not in use, and
  with a value that counts they could refuse the real project for good.
- A maintainer of one environment is not one of the others. If the move of one environment were
  enough, they could make themselves the anchor holder of all (§4.1).
- The whole history counts, and not only the commits before C. Otherwise that maintainer removes the
  other environment in the commit before, or starts a branch from before it existed and merges it.

So a team that removed an environment folder restores it before the upgrade, and can remove it after.
The restored vault repeats a version that the removal replaced (§4.4), so a maintainer runs `rotate` in
that environment first, which needs its name in `config.toml`. The question prints these steps.

An environment that a branch added in the older format, merged after the upgrade, stops every
command, because git cannot tell that branch from the attack. The refusal names the environment and
the commit, and says first: if your team did not make this environment, do not upgrade it, and use a
history without the merge, or the pin. `verify` in the pull request fails in the same way. The way
out is not to merge it: the holder of the `bf3:` anchor runs `env add` on the upgraded branch. Where
it is merged and not pushed, reset the merge. Where it is pushed, a `git revert` does not help,
because the history still holds the environment. Three things do:

- `rotate --upgrade`, when the team made the environment and the holder of the `bf3:` anchor is a
  maintainer of the merged environment. The project does not verify in this state, so step 1 makes
  an exception: the anchor in `config.toml` is that of all three keys of the person who runs it, the
  environments that moved verify from it, and the others from the older anchor. The commit after it
  is a new C. The question says which environment came with a merge: a forger can write the public
  keys of the holder into a roster of their own.
- The pin above, in every clone and every CI job, after the folder of that environment is removed.
- A history without the merge.

When two commits show moves to two `bf3:` anchors, the first one counts, by the order of the commits,
and with no order both are refused, as with two rosters (§4.5).

`env add` after the move needs only a version 1 of schema 3 that the holder of the `bf3:` anchor signed,
also when somebody else began the project: the move is read from the history, and not from the new
environment.

*Every other command keeps the format it finds.* In a project that is not upgraded, `member`
commands sign schema 2 and `set` writes a vault of schema 2, so members on 0.6 and on 0.7 can work
side by side until the upgrade. `env add` goes by the schema of `config.toml`. Each command that
writes there says that the project is not upgraded, `status` gives the upgrade as its next step, and
`verify` prints a warning, with `"post_quantum_signatures": false` in `--json`. `verify --strict`
still passes: the files are what the team signed.

*After it*, the other members read, and cannot write until the roster has their post-quantum key
(§5.2). Until a second maintainer has theirs in it, the loss of the key of the person who upgraded stops
every write and every member change for good, a `member rm` too. In the older format any other
maintainer could continue. So add the key of a second maintainer first.

*What is refused.*

- A roster of a lower schema than the one before it, as before.
- A `bf3:` anchor in `config.toml` beside an environment with no roster of schema 3, or whose first
  one another person signed.
- A `config.toml` with an older form, by the second rule above, whatever a later merge brought in.
- A `config.toml` with another `bf3:` anchor than the one whose move counts. For both, the way
  out is to take the lines from the commit that the message names. When the anchor of that commit is not
  accepted, the way out is a history without the commit.
- A `BITFORT_ANCHOR` pin of the form `bf1:` or `bf2:` beside a `bf3:` anchor. The message does not
  give the new value. The `bf3:` value does not exist before the upgrade, so CI cannot change first:
  its pin changes when the upgrade is merged, and until then one of the two sides fails. The variable
  does not take two values: a team can forget the older one, which would then accept what the upgrade
  refuses.
- A vault of schema 2 beside a roster of schema 3, except in the repair above.

*Which rosters count in the history checks after it.* Once the verified line has schema 3, a roster of
any schema counts toward the highest version (§4.3), as the next roster and as a competitor above
version K only with both signatures, checked with the two keys that the roster which decides gives the
signer. A signer with `null` there signs nothing. Else one forged Ed25519 signature on a roster v999,
of an older schema or of one that the build does not know, would refuse the project for good.

At version K a roster of any schema is a competitor when a maintainer of version K-1 signed it with the
Ed25519 key. Version K-1 has no post-quantum key to ask for more. Two people who upgrade on two
branches make this case, and so does a member change that somebody on 0.6 committed at the same time on
another branch: it must not vanish without a word. So
whoever forges Ed25519 and can push can stop the commands with a merge that joins two lines, as a
removed maintainer can. They cannot make a command accept another roster.

At version 1, two rosters compete when each was signed by the holder of an anchor that the project has
had: the `bf3:` one, or the older one that it replaced, of which the first 64 bits are compared. With
the present anchor alone, the person who upgraded, once removed from an environment that somebody else
began, could replace all of it with a version 1 of their own.

Where this does not protect:

- Before the upgrade, a forged roster or vault is accepted as before, a forged upgrade included. The
  first upgrade in the history counts. So upgrade early, and compare the anchor that `verify` prints in
  a fresh clone with the one that the person who upgraded published.
- With no git history and no pin, a reader cannot see whether every environment moved, or that another
  anchor came before.
- After the move, whoever can push can stop the commands with a merge, when a branch exists with an
  environment of the older anchor that did not move: an old pull request is enough. The holder of the
  older anchor, or whoever forges their Ed25519 signature, can make such a branch. This gives them no
  value and no anchor.
- A maintainer of one environment, or a removed one, can stop the commands with a branch from before
  the other environments existed: they move theirs there, and the older form is refused once it is
  merged. This too gives them no value and no anchor.
- A project that was upgraded without one of its older environments does not show the whole move, so
  only the pin refuses the older form there.
- The upgrade signs what the older rosters and vaults hold. A member whom a forged signature put there
  earlier stays, unless the person who upgrades sees the entry.
- With no pin, in a shallow clone or outside a repository, whoever can push can put back the whole
  project in the older format, forged ones included. The older anchor in `config.toml` is then the only
  sign.

What 0.6 does: it refuses a `config.toml`, a roster and a vault of schema 3 with the advice to upgrade
bitfort, and by rule 5 it refuses older files put back after a roster of schema 3, because it reads the
Ed25519 entry and passes over the other. So a team installs 0.7 everywhere, CI included, and then one
person upgrades the project.

`resolve` reads a common ancestor of an older schema as it reads one now. A forged ancestor can decide
which side of a value wins, and gives no value of its own.

The invite changes with it: `bfinvite3:` holds `pq_pubkey`, and the older two do not. A build of 0.7
reads all three and writes the third. 0.6 refuses it.

---

## 5. Trust model (roster signing)

The central fix over the original PRD: a plaintext public-key list is *not* trustworthy on its
own, because anyone with repo write access can append their key and receive secrets on the next
update. BitFort signs the roster.

### 5.1 Bootstrapping and anchor pinning
- `bitfort init` generates the initializer's identity, writes `roster_version` 1 with the
  initializer as the sole `maintainer`, self-signs it, and records the initializer's **anchor
  fingerprint** in `config.toml` as `trust_anchor_fingerprint`. The anchor hashes **all three**
  public keys of the identity (`hash("bitfort-anchor-v3\n" enc_pubkey | sign_pubkey | pq_pubkey)`),
  not just one. Binding the signing keys is essential: `enc_pubkey` is public and committed to Git,
  so an anchor over the encryption key alone could be forged by a repo-write attacker who copies it
  and pairs their own signing key (they still cannot produce a valid v1 signature, but only because
  the anchor pins the signing key). An anchor without the post-quantum key would fall with Ed25519
  in the same way. The anchor is `bf3:` and the first 128 bits of the SHA-256 digest. Older builds
  hashed two keys: `bf2:` with 128 bits, and `bf1:` with 64 (§4.6).
- **The anchor names who signed the first roster of schema 3.** In a project that 0.7 made this is
  version 1. In an upgraded one it is a later version, K. Its signer must be a maintainer in it, with
  the pinned anchor, and also a maintainer in version K-1, with the same encryption key and Ed25519
  key. Both signatures must verify, with the `pq_pubkey` that this roster itself gives the signer: the
  anchor pins that key. The move of the anchor counts only when every environment made it, or with the
  pin below (§4.6). Its
  `prev_digest` is under both signatures and pins every roster before it,
  by SHA-256, so those need no anchor of their own. They still verify as a chain, and version 1 of an
  older schema must be signed by one of its maintainers, whose two-key anchor is what the history
  check below compares with a first `config.toml` of an older form. While `config.toml` has an older
  form, version 1 must match it, as in 0.6.
- The fundamental TOFU gap: a **fresh clone** has no prior state, so it trusts whatever roster v1
  is present - an attacker who rewrote history could ship their own self-signed v1. Signatures
  cannot close this; only out-of-band pinning can. v1 therefore requires the anchor fingerprint to
  be verifiable outside the roster file:
  - `trust_anchor_fingerprint` in `config.toml` is the pinned value; `verify` checks that the
    signer of the first roster of schema 3 matches it.
  - `bitfort verify` **prints the anchor fingerprint** so a new contributor can compare it against
    a value published out-of-band (README badge, pinned Slack message, and ideally a signed Git
    tag `bitfort-anchor` on the init commit). Alongside the hex, the anchor is rendered as a
    12-word BIP-39 phrase, in two rows of six (surfaced by `anchor`, `verify`, `status`, and `init`) as the human
    compare layer - the words are injective over the anchor, so a word match is a hex match; the
    hex stays the source of truth. `bitfort anchor` prints both for publishing. The 4 bits left
    after 128 are zero, and not the checksum of BIP-39: with it, every published anchor would be a
    valid wallet seed phrase, which a secret scanner can report.
  - This one out-of-band comparison is the single unavoidable human trust step. Document it
    prominently; do not pretend it is automatic. `BITFORT_ANCHOR` keeps its result (below).
- **The history of `config.toml` is a witness for the anchor.** Nothing signs the file, and the
  roster is checked against the anchor in it, so whoever can push could replace all of `.bitfort/`
  with a project of their own, with the members' public keys in its roster, and pass every check.
  Every path that verifies the roster therefore refuses a `config.toml` whose
  `trust_anchor_fingerprint` or `project_id` is not the first one committed in HEAD's history. The
  project id counts because the anchor names an identity, not a project: all of one person's
  projects have the same one.
  - The two forms of one two-key anchor name the same project, and the 128-bit form counts once the
    history holds it (§4.6). A `bf3:` anchor names the same project as an older one only when the
    history, with the tree as its last commit, shows the whole move from one to the other, or when
    the pin below names it with the project id (§4.6).
  - *First*, not *any earlier one*: otherwise a replacement that was merged and then reverted would
    refuse the real project for good. A commit that removes the file does not end its history. Two
    lines of history that each began a project and were then merged have two first ones, and git
    cannot tell which came first, so the project is refused until it is pinned.
  - The file is read at the path the project is at, in its repository and in each that holds it as a
    submodule, and at a path it was moved from: one that a parent held and the same commit removed.
    That includes a file that names no project as git stores it, such as a link or a converted file.
    A project whose own `config.toml` is stored so is therefore refused once a commit removes
    another project of the repository, until it is pinned.
    Other projects in the repository are not compared.
  - It needs a full history. A cut one can hold a replacement as its first commit, so a shallow
    clone is not judged; the anti-rollback guard reports it and `--strict` fails (§5.5).
  - A replacement's vault still counts as a newer version in the vault's history (§4.4), so after a
    revert the real vault is refused until `rotate`. Passing over a commit because its `config.toml`
    names another project is not possible: the file is unsigned, so one put beside a rotated vault
    would hide the rotation, and the old vault could be put back.
  - Not seen: a branch with unrelated history; a rewritten history in a fresh clone; a new project in
    another folder, below this one, or committed before or after a separate commit removed this one
    or made its folder a link to the other, which is what a repository with several projects looks
    like; a new project in a submodule in another folder, whose files the repository around it does
    not hold.
- **`BITFORT_ANCHOR` pins the anchor from outside the repository**: `<anchor>` or
  `<anchor>/<project id>`. Every path that verifies the roster compares it, with or without git. A
  pin that does not match, is empty or is malformed is a refusal; empty is one because a CI platform
  gives an empty string for a variable that does not exist. `verify` reports whether it is set, and
  `--strict` does not require it. A pin that matches is also the way out for a project that was
  started again, and for one whose move the history does not show in full (§4.6), but only when it
  names the project id: the anchor alone would also accept a later
  swap for another project of the same identity. `run` does not remove it from the child: it is public.
- Each environment has its own roster but shares the **same** `trust_anchor_fingerprint`; a new
  environment's roster v1 must be signed by the holder of the anchor.

### 5.2 Adding a member
1. New dev runs `bitfort keygen`, which prints an invite blob containing their `enc_pubkey`,
   `sign_pubkey` and `pq_pubkey`, a name and a `kind` (§4.3), and sends it to a maintainer. The
   `kind` comes from where the key is kept: `person` for one in the OS keyring, and `service` for
   one that `identity new` prints or that `keygen` finds in a variable or an identity file (§3.1).
   `--kind` on either command replaces it: whoever makes the key knows what it is for, and a person
   who works on a machine with no keyring would else be proposed as a `service`. The opposite
   default would hide a CI key among the people.
2. A maintainer runs `bitfort member add <invite>`, which appends the member, bumps
   `roster_version`, re-signs, and re-encrypts `vault.enc` to include the new recipient. Nothing
   signs the invite, so its `kind` is a proposal, as its name is: the command prints the kind it
   signed, and `--kind` replaces it. An invite of an older build (`bfinvite1:`) has none, and
   without `--kind` the member is `unknown`; the command then names `member mark`. A `bfinvite2:`
   invite with a kind other than `person`, `agent` and `service` is refused without `--kind`: a
   signed roster with such a kind has to open, but here the maintainer can say it. The kind in an
   invite has the form of §4.3. An invite with another form, or a `bfinvite2:` with no kind, is
   malformed, also with `--kind`, and the message does not quote the value.
3. The change lands via normal PR. Reviewers see a signed roster bump.

**The post-quantum key of a member who is there already.** After an upgrade (§4.6) the roster has `null`
for every member but one, and only the member can derive their key. The member runs `keygen` again, or
runs it in the CI job that holds the two secrets: the invite is public, so it may be in a log. A
maintainer runs `member add` with that invite. When its encryption key and its Ed25519 key are both
those of a member with `null`, the command signs the next roster with that one field changed, and
re-encrypts the vault. Name, role, kind and the other fields stay, and `--name`, `--kind` and
`--maintainer` are refused there. When the member has another post-quantum key already, or only one of
the other two keys matches, it is refused.

Nothing signs the invite, so whoever changes it on its way can put in a key of their own. They would
still have to forge Ed25519 to use it, and then they sign as that member. So the command shows the
`bfk2:` fingerprint, which the member sees in the output of `keygen`, says to compare the two, and asks.
Off a terminal it needs `--yes`. A signature in the invite by the two old keys
would not help: it proves nothing against someone who forges one of them. For the same reason a member
cannot commit the key for the next maintainer write to pick up.

An invite of an older build gives a new member with `null`, and so does any invite in a project that is
not upgraded. The command says so.

The two commands that sign the first roster of an environment have no invite. `init` signs the kind
that `keygen` would propose for the same key, or the one that `--kind` gives: a person who works on a
machine with no keyring has no maintainer to correct it. `env add` takes the kind of the anchor
holder from the verified rosters of the other environments, as it takes the name: the first kind
other than `person` and `unknown`, in the order in which `env list` shows the environments, also one
that this build does not know; else `person` if one has it; else `unknown`. With a fixed `person`,
an anchor holder marked as a `service` would become a person in the next environment. Both commands
print the kind they signed, and name `member mark` when it is not `person`.

**How the three files land.** `chain.json`, `keys.json` and `vault.enc` are written to staging
paths and fsynced before any of them is renamed into place, so everything that can fail - the
encryption, the serialization, a full disk - fails with every file still holding its old bytes.
What remains is three renames, published in that order, and the order is the same for an addition
and for a removal.

**A write is refused when the files changed after the read.** `verify` hashes the three files before
it reads them, and every command that writes a vault compares them again after the encryption, right
before the first rename. A command that waits for an answer (`set KEY`, `resolve`, `member rm`)
leaves time for another one to finish. Without the check its secret is lost with no message, or a
vault encrypted to a removed member replaces the one without them. There is no lock: two writes that
pass the check in the same instant can still lose one of the two.

After the check, a crash between the renames leaves one of two states:

- A crash after the chain leaves a redundant tail holding the roster still in `keys.json`, which
  chain verification ignores.
- A crash after the roster leaves a vault written for the previous version - `Drift::Behind`
  (§4.4). Every read refuses it and names `bitfort rotate`, or `bitfort rotate --upgrade` when the
  roster is the first one of schema 3 (§4.6). The command re-encrypts and re-signs
  against the roster on disk and so completes the change in either direction. This holds even
  when the departing member was the last to write the vault, because the payload is
  authenticated against the roster it names rather than against the new one (§4.4); `rotate`
  warns that the writer is no longer a member before it adopts their contents.

Vault-first would leave the opposite state, and it is worse both ways: on an addition the vault
is readable by a key no signed roster lists, which is a silent grant; on a removal, reads
continue against a `keys.json` that still lists the member being removed, and the repair -
re-running the membership change - cannot be checked to be the *same* one, so removing anybody
else silently undoes it.

### 5.3 Rejecting a rogue key
If someone hand-edits `keys.json` to add a key without a valid maintainer signature over the new
`roster_version`, `bitfort verify` (and every encrypting command) fails with a clear error. CI
should run `bitfort verify --strict` on every PR (non-zero exit on any roster failure).

### 5.4 Maintainer promotion/demotion
**Not implemented.** There is no command that changes an existing member's role; `member add`
refuses an identity already on the roster, so a role is fixed when the member is added. Changing
one means `member rm` followed by `member add --maintainer`, and because removing the last
maintainer is refused, a second maintainer has to be added before the first can go. Were it
implemented, a role change would be a roster change and would have to be signed by an existing
maintainer. Demoting the last maintainer is refused. So is removing **yourself**: the re-encrypted vault has to be
signed by a member of the roster it is written for (§4.4), and a departing member is not one.
Revocation is someone else's action - a member who is leaving should not be the last person to
write the vault.

The `kind` of a member (§4.3) can change: `bitfort member mark <kind> <name>...` signs a roster at
the next version with that field changed for each member named, and re-encrypts the vault, as each
roster change does. Keys, role and the other fields stay, so a maintainer can mark themselves and the
last maintainer. It takes `person`, `agent` or `service`.

- It takes several names because `chain.json` keeps every version of the roster whole, about 2.3 KB
  for each member: after the move to schema 2 a team marks all of its members (§4.6). The kind comes
  first because a name can hold any printable character.
- A name is matched exactly, as in `member rm`, and one given twice counts once. When one of the names
  is not a member, it changes nothing and says which.
- When some of the members have that kind already, it signs one version, and the output names the ones
  that changed.
- When every member named has that kind already, it writes nothing. It opens the vault before it
  compares, so after an interrupted change (§5.2) it refuses and names `rotate`, and does not report
  a success beside a vault that no command reads.

### 5.5 What verification does and does not protect
**Every path verifies the roster, and refuses on failure - reads included.** There is no
warn-and-continue tier. It existed because the chain was reconstructed from Git history, which is
unavailable in a shallow clone or outside a repository; the chain lives in `chain.json` now
(§4.3), so verification always works and there is nothing left to degrade to.

- **Write paths** (`set`, `unset`, `member add/rm/mark`, `rotate`, `env add`, `import`, `resolve`)
  verify before re-encrypting. This is where trust matters most: it stops secrets being encrypted
  to a rogue or re-added key. They also report an anti-rollback witness that could not run, the
  way read paths do: a write in a shallow clone or outside a repository is exactly where a
  downgrade would go unnoticed.
- **Read paths** (`run`, `get`, `export`, `list`, `status`) verify too, for a different reason.
  Roster verification cannot grant *you* access - `age` decryption consults only your identity and
  the ciphertext - but the verified roster is what authenticates the **vault payload** (§4.4), and
  a read path that continues past a failed roster is exactly how a forged vault reaches `run`.
  `member list` refuses as well, for a third reason: editing `keys.json` needs no key, so a
  listing of an unverified roster shows rows that nobody signed.
- The dedicated `verify` command exits non-zero on any **hard** failure in either signed file:
  a bad chain, a rollback, roster tampering, a vault no member of its roster signed, a vault
  addressed to more keys than that roster has members, a vault that has drifted from `keys.json`
  in either direction, or one that is missing or damaged. It is the gate CI runs on a pull
  request, so it must see what `run` would refuse - on the diff that introduced it, not at
  deploy time. Only two cases are reported
  as *not checked* rather than failed: no usable local identity, and an identity that holds no
  seat in this environment. Neither can see an older vault encrypted again (§4.4), and the vault
  line says so (`"encrypted_again_checked": false` in `--json`). A reviewer comparing the anchor on a fresh clone is in the first,
  and so is a runner with no identity variables and no reachable OS keyring; there `status` and
  `verify` show the keyring error, not the advice to run `keygen`, because `keygen` stores into
  that keyring. So is a machine whose configured identity source does not load (a malformed key,
  `BITFORT_SIGN_IDENTITY` without `BITFORT_IDENTITY`, an unreadable identity file); `status` and
  `verify` show that source's error, for the same reason.
  `--strict` adds two meanings. **Anti-rollback must be enforceable here**, so it also fails
  outside a git repository and in a shallow clone. And **a configured identity source must
  load**: in CI one that does not is a broken secret, and the gate would pass a vault it never
  authenticated. No source at all still passes, empty variables included (§3.1), so a pull
  request from a fork is the reviewer with no identity. CI runs `verify --strict`.

---

## 6. CLI surface

Binary: `bitfort`. All commands operate on the `.bitfort/` dir found by walking up from CWD.

| Command | Purpose |
|---|---|
| `bitfort status` | One-screen readout of the environment's security posture (roster, vault, git/gitignore state, plaintext `.env*` files in the project root) and the next step. Git says whether `.env`, `.env.local` and each `.env*` file in the project root that is not a template are ignored (`git check-ignore --no-index`, so a rule in a parent `.gitignore`, `.git/info/exclude` or `core.excludesFile` counts, a later `!` rule undoes an earlier one, and a tracked file a rule matches counts as ignored: it is reported as tracked); the line names each one git does not ignore. Outside a git repository nothing commits a file, so it is not checked, and `dotenv_gitignored` in `--json` is null. Read path (see "Plaintext `.env` files in `status`" below). |
| `bitfort init [--name <n>] [--kind person\|agent\|service] [--no-agents-md]` | Create `.bitfort/`, generate initializer identity, pin anchor fingerprint, write `development` roster v1 + empty vault. Ensures `.env*` is gitignored: it adds the line `.env*` to the root `.gitignore` when the line is missing, or, in a git repository, when git still does not ignore `.env` or `.env.local` (a later `!.env`, say; the line added last wins). A root `.gitignore` that is a link, or not a regular file, stops it, because git does not follow such a link and a read of a pipe would hang. Writes the block for coding agents into `AGENTS.md` and an existing `CLAUDE.md` (§7.2) unless `--no-agents-md`; a file larger than 16 MiB is left alone. On a TTY it is a guided wizard (prompts name/first env, offers to import a discovered `.env` and to `git init`+commit); off a TTY it stays fully non-interactive with defaults. |
| `bitfort keygen [--name <n>] [--kind person\|agent\|service] [--invite]` | Generate a local identity if none exists (idempotent); print public keys / invite blob. `--name` is the display name embedded in the invite, and `--kind` the kind (§5.2), which is not stored. `--invite` prints only the blob on stdout. |
| `bitfort identity new [--name <n>] [--kind person\|agent\|service] [--force]` | Mint a fresh identity for a machine with no keyring (CI, containers) and print both secrets plus its invite blob (§7.1), of kind `service` without `--kind` (§5.2); never touches the keyring. Refuses a terminal without `--force`. `--json` prints one object with the keys `BITFORT_IDENTITY`, `BITFORT_SIGN_IDENTITY` and `invite`; that form is not an identity file. |
| `bitfort import <path> [--env <name>] [--from dotenvx] [--delete-source]` | Migrate an existing `.env` (or dotenv-format file) into the vault. A file larger than 16 MiB stops it, so a link to a file that does not end (`/proc/self/pagemap` on Linux) cannot make it read forever; a pipe such as `<(command)` is read to its end. The adoption on-ramp; advises deleting the source `.env` (or deletes it with `--delete-source`). A value that starts with `encrypted:` stops it: that is a file dotenvx encrypted, and the value is ciphertext. `--from dotenvx` reads such a file through `dotenvx get --format json --strict --overload`, so it stores the values `dotenvx run` gives the app (decrypted, `${VAR}` expanded, `$(...)` run), through a pipe and never a file. dotenvx runs each `$(...)` as it reads the file, even without the key, so a `$(` on any line stops the import before dotenvx starts (a line that starts with `#` too: inside a double-quoted value that spans lines, dotenvx reads it as part of the value): `status` suggests this import for a file that a cloned repository chooses. Ciphertext is base64 and holds none. A command inside an encrypted value runs when dotenvx holds its key, and dotenvx reads `.env.keys` beside the file, so a `.env.keys` that git tracks stops the import too: it came with the repository, which then chose both the command and its key. Every repository whose work tree holds the file's folder is asked, from its top, where git uses that `.git` and never a bare repository planted below it; tracked files and their folders are compared with the key file and its folder by identity, not by name, because a file system that ignores case puts a committed `app/.env.keys`, or a superproject's file, into the folder `App` of the file or of a submodule. Where a `.git` exists above the file and git cannot answer (a repository that another user owns), the import stops too. The file is named by its real folder and its own name, and the `$(` check, the key-file check and dotenvx all read that path (dotenvx resolves `..` as text); dotenvx runs in an empty folder that `import` makes for it (mode 0700, in the temp folder, removed after), never in the file's folder: dotenvx 1.30 to 1.72 run a program or module from their working folder as they read a file (`node_modules/.bin/dotenvx-pro`, `dotenvx-ops`, `dotenvx-vlt`, `dotenvx-armor`, or `@dotenvx/dotenvx-pro`), and with a `DOTENV_PRIVATE_KEY*` variable set dotenvx also reads `.env.keys` from there. dotenvx before 1.55.0 puts the `-f` path into a shell command line, where a folder name can run a command, and dotenvx 1.55 asks a `dotenvx-ops` on `PATH` for the private key whatever the environment says, so `import` first asks `dotenvx --version` in that folder and stops on a version below 1.56.0 or one it cannot read. A file or a `.env.keys` that is a symbolic link stops the import: dotenvx would follow it on its own (one through `/proc/self/cwd` follows each process's working folder), and resolving the file here would move the key file to wherever the link points. A path that has a comma, ends in white space or is not UTF-8 stops it as well, because dotenvx 2.x splits `-f` at commas and trims each piece, and so would read files that no check read; and dotenvx does not get `DOTENV_CONVENTION` or `DOTENV_CONFIG_CONVENTION`, which make dotenvx 2.x also read `.env.local` and the like. A key file that git does not track may still not be the user's: a tool such as a package manager can write one, and the repository decides what git ignores, so nothing in git tells the two apart. So `import` shows the key file's path and asks whether it is the user's before dotenvx starts; off a terminal it needs `--yes`. A failed `dotenvx` run or a value still encrypted stops it, and the `dotenvx` child does not get the identity variables. dotenvx 2.x reads an `op://` value from the user's 1Password (`op read`) and a `bw://` value from Bitwarden (`bw get`), so a value a repository wrote would copy one of the user's secrets into the vault: dotenvx gets `DOTENVX_NO_1PASSWORD` and `DOTENVX_NO_BITWARDEN` set to `true`, which leave such a value as text (dotenvx 1.x reads neither), and such a value stops the import. dotenvx 2.x also finds a private key by the public key a file names, in the user's OS keychain, 1Password, Bitwarden or dotenvx Armor; such a key serves every folder and the public key is public, so a repository could ship a file encrypted to it with a `$(...)` in a value, and no question would come. dotenvx 1.56 to 1.72 kept keys in dotenvx Ops, through a `dotenvx-ops`, `dotenvx-vlt` or `dotenvx-armor` program. dotenvx gets `DOTENVX_NO_NATIVE`, `DOTENVX_NO_ARMOR`, `DOTENVX_NO_OPS`, `DOTENVX_NO_VLT` and `DOTENVX_OPS_OFF` set to `true` too, which with the two above turn every store off: only the `.env.keys` beside the file, asked about as above, or a `DOTENV_PRIVATE_KEY*` variable the user sets, decrypts. When dotenvx fails with no `.env.keys` there, the error says to set that variable. Both forms skip `DOTENV_PUBLIC_KEY*`, dotenvx's public key, and stop on a `DOTENV_PRIVATE_KEY*` name, which means the file is `.env.keys`. |
| `bitfort anchor [--share]` | Print the trust anchor (hex + 12-word phrase) to publish out-of-band; `--share` emits a plain paste block. |
| `bitfort verify [--strict]` | Verify roster: signature chain, anti-rollback vs git history, anchor vs git history and `BITFORT_ANCHOR`, env match. Exits non-zero on any hard failure; `--strict` also fails when protection is best-effort (e.g. outside a git repo), for CI. |
| `bitfort set KEY[=VALUE]` | Add/update a secret. With the value omitted it is read without echo from the terminal (no shell history leak): one line, an empty answer changes nothing, and a paste of several lines is refused and discarded whole, because the lines left in the terminal would run in the shell and stay in its history. Or it is read from stdin when stdin is not a terminal - `printf %s "$SECRET" \| bitfort set KEY`, the headless path, one trailing newline stripped. Re-encrypts. Overwriting an existing key confirms first (skip with `-y`). |
| `bitfort unset KEY` | Remove a secret. Re-encrypts. Confirms first (skip with `-y`). |
| `bitfort get KEY` | Decrypt and print one value (guarded; warns it exposes plaintext). |
| `bitfort list [--all]` | List secret **keys** (never values). `--all` shows which environment holds which key; one where this identity holds no seat shows as locked, and any other failure stops the command. |
| `bitfort run [--clean] [--redact] -- <cmd> [args...]` | Decrypt in-process, inject into child env, exec, forward signals, propagate exit code. `--clean` starts from a minimal env. `--redact` replaces each value in the child's piped output with `[REDACTED:KEY]` (§7). |
| `bitfort export [--format dotenv\|shell\|json] [--force]` | Print decrypted secrets (explicit, for CI bridges). Warns loudly; refuses to print to a terminal without `--force`. |
| `bitfort scan --staged [--env <name>]` | Find vault values in the files staged for the next commit, by exact bytes, and exit 1 when there is one. Names the file, line and key, never the value. A read path in every environment it can open, or in `--env` alone (see "Scanning staged files" below). |
| `bitfort hook install` | Write a git pre-commit hook that runs `bitfort scan --staged`. Never edits a hook it did not write; where one exists, or `core.hooksPath` is set, it prints the line to add. |
| `bitfort env add <name>` | Create a new environment (own roster + vault), rooted at the same trust anchor. Anchor-holder only. |
| `bitfort env list` | List environments and per-env roster/verification status. As in `list --all`, an environment with files on disk that the unsigned `config.toml` does not list is shown and marked. |
| `bitfort member add <invite>\|- [--maintainer] [--name <n>] [--kind person\|agent\|service]` / `bitfort member add --agent <name> [--read-write] [--force]` | (maintainer) Add recipient to the target env, bump+sign roster, re-encrypt. The invite proposes the member's `kind` (§4.3), and `--kind` replaces it. An invite of a member whose post-quantum key the roster does not have adds that key, after a question (§5.2). With `--agent`, mint the recipient's identity, add it as a plain member of kind `agent` (`--kind` is refused there), and print its `BITFORT_IDENTITY`, which reads only; `--read-write` also prints its `BITFORT_SIGN_IDENTITY` (§7.2). Works on a roster that is not committed yet, because its predecessor is in `chain.json`; until `.bitfort` is committed, git cannot witness the version, so the command warns and `verify --strict` fails (§4.3). A display name must be printable ASCII (U+0020 to U+007E) of at most 64 characters, so it cannot forge a row in `member list` nor impersonate another member with an invisible character. |
| `bitfort member rm <name>` | (maintainer) Remove recipient, bump+sign roster, re-encrypt (see rotate). Refuses the last maintainer. Confirms first (skip with `-y`). Then names each other environment where that member can still have access (§8). |
| `bitfort member mark <kind> <name>...` | (maintainer) Say what holds the key of each member named: `person`, `agent` or `service`. Bump+sign roster, re-encrypt (§5.4). |
| `bitfort member list` | Show the target env's verified roster, with the role and the `kind` of each member. `--json` has `kind` too, and `signed_at` and the name for `signed_by` of the roster, both null for one of schema 1. A piped line is `fingerprint  role  kind  name`; the name comes last because it can hold spaces. Refuses a roster that does not verify (§5.5). |
| `bitfort rotate [--upgrade]` | Re-encrypt vault to current roster with fresh ciphertext; advises rotating the upstream values via `bitfort set`. With `--upgrade` (maintainer of every environment), sign every environment in the format with two signatures and write the new trust anchor (§4.6); confirms first (skip with `-y`), and `--env` is refused with it. |
| `bitfort resolve [--ours\|--theirs]` | After a merge/rebase conflict, merge both vault sides and re-encrypt cleanly; a key changed on both sides needs `--ours`/`--theirs`, or an answer for each such key on a terminal (see §4.5). |
| `bitfort completions <shell>` | Print a shell completion script (bash/zsh/fish/…) to stdout. |
| `bitfort man` | Print the man page in roff to stdout. |

Global flags: `--env <name>` (selects environment; default `config.default_env`), `--dir <path>`,
`--json` (JSON output on `status`, `list`, `verify`, `anchor`, `member list`, `env list` and
`identity new`, `member add --agent` and `scan`; other commands keep their text output, no command
asks a question under it, and the terminal guards on `export`, `identity new` and `member add
--agent` still refuse a terminal), `-y`/`--yes` (skip the confirmation on destructive commands -
`unset`, `member rm`, overwriting `set` -, on `rotate --upgrade`, on a `member add` that adds a key
to a present member, and on the key file that `import --from dotenvx` decrypts with; required off an
interactive terminal), `-q`/`--quiet` (drop decorative output, keeping facts/data/errors). Almost
every command is environment-scoped; `--env` selects which roster+vault under `environments/` it
acts on.

**Who may answer a prompt.** A question is asked only when **both** stdin and stdout are
terminals. With stdout on a terminal and stdin on a pipe the piped bytes would answer every
prompt in turn, so `printf 'name\nstaging\n' | bitfort init` would record that name and that
environment, and accept the git commit it is offered next. Layout does not care where stdin
points, so tables and chrome still follow stdout alone. The reads that follow stdin instead
are `set`'s value and the invite of `member add -`, which are data and not answers to a question.
The look of an error or a question follows stderr, where it is written.

**Rendering secrets safely.** `export` writes text that a shell or a dotenv reader then
interprets, so both exporters are escaping code, not formatting code:

- A **name** is emitted verbatim, so both refuse one that is not an environment variable name.
  `BAD; touch /tmp/PWNED #` would otherwise be a second command under the documented
  `eval "$(bitfort export --format shell)"`. The same rule runs wherever a name enters a vault
  (§4.4), so this guard only ever fires on a payload written by something else.
- A **value** is quoted: `--format dotenv` double-quotes it with `\`, `"`, and every control
  character escaped; `--format shell` single-quotes it, escaping an embedded `'` as `'\''`, and
  emits every other byte verbatim.
- `--format shell` therefore does **not** escape control characters, and the asymmetry is
  deliberate. Its output is `eval`ed, so it must reproduce the value byte for byte in every
  shell, and POSIX `sh` has no escape inside `'...'`. ANSI-C quoting (`$'...'`) looks like the
  answer and is not: `sh` has no such construct, so it reads the `$` as a literal, opens an
  ordinary single-quoted string, and ignores the `\'` - the string closes at that quote and the
  rest of the value becomes shell text. That is command injection under `/bin/dash` (`/bin/sh`
  on Debian, Ubuntu and Alpine, and the shell every `make` recipe uses). The terminal exposure
  is bounded differently here: `export` refuses to write to a terminal without `--force`, and
  the output is a file to evaluate rather than text to read. Use `--format dotenv` or
  `--format json` to read one.
- **`--format dotenv` round-trips byte for byte**, because `import` reads back exactly the
  escapes `export` writes (`\\`, `\"`, `\n`, `\r`, `\t`, `\xNN`, `\uNNNN`). The two were
  asymmetric: `export` escaped and `import` did not un-escape, so `bitfort export > .env`
  followed by `bitfort import .env` - a documented recipe - stored a password holding `"` with a
  backslash in front of it, and doubled every separator in a Windows path, with exit 0 and no
  warning. Only double quotes carry escapes. A single-quoted value is literal, as in the shell
  and in every dotenv reader, and this crate never emits one.
- **That rule governs a hand-written `.env` too, and it is the dotenv convention rather than a
  BitFort one**: every mainstream loader un-escapes a double-quoted value and takes a
  single-quoted one literally. So `WINPATH="C:\temp"` imports with a tab, because that is the
  value the loader was already handing the app - importing it literally would have changed the
  secret on the way in. A path meant literally belongs in single quotes, and `bitfort get` shows
  what was stored before the source file is deleted.

**Parse errors withhold what they read.** A `.env` line that does not parse is usually the body
of a multi-line secret - a PEM key wraps onto lines with no `=`, and its base64 padding puts one
on the rest - so `import` reports the line *number* and never the line or the name in front of
`=`. A value is one physical line: a multi-line secret imports as a double-quoted `\n` escape,
which is what `export` writes, but one wrapped across real lines in a hand-written `.env` is not
importable and is added with `bitfort set`.

**Scanning staged files.** `scan --staged` looks for the exact bytes of each decrypted value in
each file the index adds or changes against `HEAD`, reading the content staged for the commit,
not the working tree. Deletions add no bytes and submodules are another repository's, so
neither is read. It is a read path in every environment, or in `--env` alone. Every
environment means each one with files under `environments/` as well as each one `config.toml`
lists: that file is tracked and unsigned, so dropping a name from it must not take a vault out
of the scan, and a directory under `environments/` whose name is not an environment name is an
error. In each, the roster verifies and the vault authenticates before its values are used,
and a failure in any of them is an error, because a vault left out is a set of values nobody
looked for. The one exception
is an environment where this identity holds no seat, which core reports only when the
verified roster does not list it (§4.4): its vault holds nothing this user can leak, so it is
named and skipped. A vault replaced under a listed member is refused, not skipped, or anyone
who can write `vault.enc` could take the environment out of the scan. An environment
`config.toml` lists with no file on disk is named and skipped too: no local file holds its
values. One with only some of its files fails. `--env` accepts a name from either source, and an
unknown one fails even with nothing staged. With no environment open, the command fails. With nothing staged it decrypts nothing, so an empty commit needs no
identity. It reads one staged file at a time, so its memory follows the largest file, not the
sum. It exits 0 for nothing found, 1 for a finding, and 2 when it cannot scan, the `grep` and
`diff` convention, so a script can tell a finding from a failure. Three things are not matched, on
purpose:

- A value shorter than 8 bytes (`PORT=3000`), whose bytes turn up in ordinary files.
- A key listed in `.bitfort/scan-ignore`, one name on each line (`#` starts a comment), for a
  value that is config rather than a secret. A line that is not an environment variable name is
  an error, since it is probably a key the user meant to name; the error gives the line number
  and withholds the line, which may be a pasted `.env` line. The file is tracked, so whoever
  edits it decides what is not looked for, and every scan prints the keys it lists. Only a
  regular file of up to 64 KiB is read, and a link there is refused, because git stores the link
  and not the list: committed as a link to a pipe, it made every scan, and so every commit through
  the hook, hang, and as a link to a file outside the repository, every scan printed that file's
  lines as the keys it skips.
- A transformed copy of a value: base64, URL encoding, a value split across two string
  literals. The match is on exact bytes, and the public docs say so.

What the commit adds is what is scanned, so two commits are not covered: `git commit --amend`
compares the index with `HEAD`, so a value already in the commit being amended is not scanned
again; and a merge with no conflict runs the `pre-merge-commit` hook, not `pre-commit`.

The output names the file, the line and the key, never the value (invariant 6), and a path is
printed with its control characters escaped. A value held under the same key in two
environments is one finding that names both.

**Plaintext `.env` files in `status`.** `status` lists `.env` and each `.env.<name>` in the
project root. A link counts by what it points to, and anything but a regular file is left out,
since reading a FIFO or a device would never end. A file is read up to 16 MiB, so a link to a
file that does not end, such as `/proc/self/pagemap` on Linux, is named as one that cannot be
read. With no such file it looks up no key and
decrypts nothing. Otherwise it looks for the values of every environment whose vault opens here
in the state the read paths use, with the rules of `scan`: exact bytes, 8 bytes or more, and not
the keys in `scan-ignore`. A value is looked for in the bytes of the file and in each value as
the dotenv parser reads it, so a quoted value with an escape is found too. A file that holds a
value is a warning, and a failure when git tracks it, because history keeps the value. A file
git tracks that is not a template is a failure whatever it holds, for the same reason. The next
step is to delete the file, or, for a tracked one, to `git rm --cached` it and change the
credentials it holds. `status` also names the keys a file assigns that no open vault holds, with
`bitfort import` as the next step, or `bitfort import --from dotenvx` for a file that holds
dotenvx ciphertext. dotenvx's own keys (`DOTENV_PUBLIC_KEY*`, `DOTENV_PRIVATE_KEY*`) are not
counted, because `import` never adds them. A name a vault refuses is left out, and so is a template
(`.env.example`, `.env.sample`, `.env.template`, `.env.dist`), which lists keys on purpose. An
environment whose vault does not open here is named as not checked, and a file that cannot be
read is named as such, not raised as an error. The output names files and keys, never a value,
and a file name is printed with its control characters escaped. A cloned repository chooses the
names, so in a suggested command a name is one shell word, in single quotes unless it is plain,
and a name with a control character gets no command. The exit code of `status` does not change.

**The pre-commit hook.** `hook install` writes the file git runs as `pre-commit`
(`.git/hooks/pre-commit`, or the common directory's in a linked worktree). It runs
`bitfort scan --staged`, with `--dir` when `.bitfort/` is below the work-tree root, since git
runs a hook from the root. It runs the absolute path of the binary that installed it while that
file is there, else `bitfort` from `PATH`; with neither it refuses the commit and says why. The
installing binary comes first because an older `bitfort` earlier on `PATH`, with no `scan`,
would refuse every commit; `PATH` stays as the fallback for an install path that is gone, and
the installing path covers a git GUI started from the macOS Dock, which often lacks the
Homebrew directory on `PATH`. It refuses to install
when a hook already exists or `core.hooksPath` is set (a hook manager such as husky then owns
the hooks), and prints the line to add instead; it never changes an existing file. A hook that
carries its marker comment but differs (another `--dir`, or an edit) is reported as its own
older hook, to delete first.

`git commit -a` and `git commit <path>` stage into a temporary index and name it in
`GIT_INDEX_FILE` for the hook. `scan` passes that index to the one git call that reads it,
`diff-index`. Every other git call clears the variables that redirect git, `GIT_INDEX_FILE`
among them (`crates/core/src/git.rs`); clearing it here would scan the repository's own index
and miss exactly the files the commit adds. The index must be inside this repository's git
directory, where git puts the one it gives a hook; any other is refused, since an index from
another repository compared with this `HEAD` can read as nothing staged. The hook guards
against an accident, not against the person committing: `git commit --no-verify` skips it.

---

## 7. Runtime injection (`bitfort run`)

The corrected engine. Requirements the original snippet missed:

- **Propagate the child's exit code.** `bitfort run -- foo` must exit with `foo`'s exit code, not
  a generic error - otherwise it breaks CI, `&&` chains, and shells.
- **Signal forwarding.** SIGINT/SIGTERM to `bitfort` must reach the child; wait for it to exit.
  On non-zero-signal termination, exit with `128 + signal` (Unix convention).
- **Job control (Unix).** The child runs in a process group of its own, and the controlling
  terminal is handed to that group for the duration. A terminal signal then reaches the child
  once, from the kernel, instead of once from the kernel and again from the forwarder - which is
  what made one Ctrl-C look like two to a dev server whose second Ctrl-C means "force quit".
  Three consequences the implementation has to carry:
  - The terminal *must* be handed over. A background process group is stopped by SIGTTIN the
    moment it reads the terminal, which is what a dev server does for its keyboard shortcuts.
  - Ctrl-Z now stops the child's group and not bitfort's, so `bitfort` follows the child into
    the stop: it takes the terminal back, stops itself, and hands the terminal back when the
    shell continues it. Otherwise it would wait on a stopped child while holding the terminal.
  - The terminal goes back to the process group that held it, on every path out of `run`, and it
    is never taken at all when `bitfort` did not hold it (`bitfort run ... &`).
- **Handlers before the child.** Signal handlers are installed before `spawn`, not after. In the
  window between them a SIGTERM took bitfort's default action, killing it and orphaning a child
  that holds every secret.
- **Cross-platform command resolution.** On Windows, resolve `npm` → `npm.cmd` etc. (use a
  which-style lookup or `cmd /C` fallback). On Unix, exec the resolved path.
- **Env composition.** Inherit the parent env, then overlay BitFort secrets (secrets win). Do not
  `env_clear()` by default (breaks PATH); offer `--clean` to start from a minimal env.
- **Never hand the child the identity.** `BITFORT_IDENTITY`, `BITFORT_SIGN_IDENTITY`, and
  `BITFORT_IDENTITY_FILE` are removed from the child's environment on both the inherited and the
  `--clean` path. The CI recipe (§7.1) puts the private key in bitfort's own environment, so
  without this any build step inherits a key that decrypts every `vault.enc` revision in Git
  history, for every environment that member belongs to.
- **Refuse to inject a process control variable.** `PATH`, `NODE_OPTIONS`, `PYTHONPATH`,
  `PERL5LIB`, and anything under `LD_`, `DYLD_`, `GIT_`, or `BITFORT_` decide what the child
  *runs* rather than what it reads. A vault's signature identifies its author; it does not
  license that author to execute code on every teammate's machine (§2). Set such a variable in
  the environment that launches bitfort instead. Enforced wherever vault contents become - or
  are about to become - an environment. Two boundaries, one rule each. On the **write** side it
  is refused in `Project::save_vault`, which every command that writes a vault goes through -
  `set`, `unset`, `import`, `resolve`, `rotate` and the membership commands - so none of them
  can be forgotten (`set` and `import` also check earlier, so the refusal arrives before the
  user is asked to type a secret). On the **use** side `run` refuses to inject one and `export`
  refuses to emit one, its output being `eval`ed or read by a dotenv loader, which is the same
  injection a step later. A vault that already holds such a name still *decrypts*, deliberately,
  so `list` and `status` can show what has to be removed.
- **No stdio interception.** Inherit stdin/stdout/stderr directly, so `run` stays byte for byte
  transparent, for example around a stdio MCP server. `--redact` is the one exception, below.
- **Redaction is opt-in (`--redact`).** Each of the child's stdout and stderr that is not a
  terminal goes through a pipe to bitfort, which writes it on with each value replaced by
  `[REDACTED:KEY]`, for output that an AI agent or a log reads:
  - The values are the ones `scan` looks for (§6): 8 bytes or more, except the keys in
    `.bitfort/scan-ignore`. A warning names the shorter keys and the ignored ones, so nobody
    takes them for redacted; the ignore file is tracked and unsigned, as `scan` says too. Only
    exact bytes match; an encoded copy (base64, URL encoding) passes.
  - Where values overlap, the whole run is replaced, with one `[REDACTED:KEY]` for each value
    in it: replacing only the first would write the rest of the next in the clear. A value can
    arrive in two writes, so the bytes at the end of the output that are the start of a value
    wait for the next write or the end of the stream. No other byte waits, and no timer
    decides anything, so a line such as `ready` is not held back.
  - A stream that is a terminal passes through unchanged, with a warning that names it.
    Redacting it needs a pseudo-terminal of bitfort's own; the child would then sit in another
    session, could not be the terminal's foreground group, and a terminal signal would reach
    bitfort instead of the child. Redirecting stdout and stderr does not touch the controlling
    terminal, so job control and signal forwarding are the same with the flag.
  - `run` ignores SIGPIPE in bitfort: a reader that goes away (`| head`) fails bitfort's write,
    the pipe to the child closes, and the child gets the broken pipe on its own next write, as
    it would with no bitfort between. The child starts with the default SIGPIPE
    (`std::process::Command` resets it before `exec`).
  - `run` returns when the child has exited and its output has closed, so a background process
    that keeps the output open keeps `run` waiting. The terminal goes back when the child
    exits, and signals are forwarded to the child's group until `run` returns, so Ctrl-C,
    `kill <bitfort>` or a hangup still ends that process. (signal-hook does not put the
    default action back when it unregisters, so stopping the forwarder at the child's exit
    would leave bitfort ignoring SIGTERM.)
  - The values stay in bitfort until the child has exited and its output has closed, which is
    the exception to the next rule. The child holds the same values in its environment for
    that time, so this adds nothing an attacker who can read the child does not already have.
- **Zeroize the parent's plaintext buffers** after spawn using `zeroize`, on the error paths as
  well as the success path. `Vault::decrypt`'s plaintext buffer and `Vault::encrypt`'s JCS buffer
  are zeroized on drop for the same reason, and `Vault`'s `Debug` prints names only. Beneath
  that, the `bitfort` binary's global allocator wipes every heap block before it frees it. That
  reaches the copies `zeroize` cannot: those that dependencies make and free themselves
  (`serde_jcs` buffers each value while it sorts the keys it signs, `std::process::Command` keeps
  its own copy of the child's environment), and the old block a reallocation leaves when it
  moves. `scripts/check-heap-wipe.sh` checks this against the real binary on macOS. None of this
  protects the child (documented non-goal); it keeps plaintext out of the
  BitFort process's freed memory and out of anything that logs.

Reference shape (illustrative, not final):
```rust
use std::process::{Command, Stdio};
use std::collections::HashMap;
use zeroize::Zeroize;

pub fn run(target: &str, args: &[String], mut secrets: HashMap<String, String>) -> anyhow::Result<i32> {
    let program = resolve_program(target)?; // handles .cmd on Windows / PATH lookup

    let mut cmd = Command::new(program);
    cmd.args(args)
       .stdin(Stdio::inherit())
       .stdout(Stdio::inherit())
       .stderr(Stdio::inherit());

    for (k, v) in &secrets {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn()
        .map_err(|e| anyhow::anyhow!("failed to spawn `{target}`: {e}"))?;

    // scrub the parent's copies; the child already holds its own env
    for (_, v) in secrets.iter_mut() { v.zeroize(); }

    // waits with WUNTRACED, follows the child into a stop, and maps a signal death to 128 + N
    supervise(&mut child)
}
```
`main` returns `ExitCode::from(u8::try_from(code).unwrap_or(1))`, so the destructors that scrub plaintext still run - `std::process::exit` would skip them.

### 7.1 Headless and CI usage

`bitfort run` is the same on a laptop and in CI - the only difference is where the identity comes
from (§3.1). The integration is **one generic pattern, not per-platform code**; BitFort ships no
CI-provider integrations, only a documented recipe:

1. Create a dedicated CI identity: `(umask 077; bitfort identity new --name ci > ~/ci.key)` (on
   a trusted machine), then a maintainer runs `bitfort member add` with the invite blob it
   prints. The file goes outside the repository, and `umask 077` gives a new file the 600 mode
   the identity-file loader requires; writing over an existing file keeps that file's mode, so
   `chmod 600` it.
   `keygen` cannot serve here: it is idempotent, so it returns the operator's own identity, and
   only `identity new` and `member add --agent` (§7.2) print private key material.
2. Store both halves as secrets in the CI platform (GitHub Actions secret, GitLab CI variable,
   etc.), exposed to the job as `BITFORT_IDENTITY` and `BITFORT_SIGN_IDENTITY`. A job that only
   reads gets `BITFORT_IDENTITY` alone, a read-only identity (§3.1). The printed text block is
   also a valid `BITFORT_IDENTITY_FILE` if the platform mounts files instead; the `--json` form
   is not.
3. Check out **full history** - `actions/checkout` defaults to `fetch-depth: 1`, and a shallow
   clone cannot witness the highest committed `roster_version`, so anti-rollback is not enforced
   there (§4.3). Set `fetch-depth: 0` if the job runs `bitfort verify --strict`.
4. Prefix the build/deploy step: `bitfort run -- <build command>`.

Because the mechanism is just "a key in the environment + a process wrapper," the identical
recipe works on GitHub Actions, GitLab, CircleCI, Fly, Railway, and self-hosted runners. The v1
docs cover GitHub Actions as the canonical example; the rest is the same three steps.

Messaging discipline (secret zero): the honest pitch is "store **one** rotatable key in your CI
secret store instead of pasting **N** plaintext secrets into a dashboard, and keep every
environment in sync from one Git-tracked vault." BitFort does not eliminate the CI platform's
root-of-trust; it consolidates and versions it. See the threat model (§2) and §8.

### 7.2 AI agents

A cloud agent (a coding agent that runs on a vendor's machines) is a headless consumer like a
CI job, so it uses the same mechanism: one identity, given to the agent's launcher as
`BITFORT_IDENTITY`. By default the agent gets no `BITFORT_SIGN_IDENTITY`, so it is a read-only
identity (§3.1). An agent reads text that other people write, and that text can steer it, so it
does not get the power to change a value that every member of the environment then uses, and a
reviewer could not see in a diff. `bitfort member add --agent <name>` makes that identity in one
step:

1. It mints a fresh identity, as `identity new` does, and never touches the keyring.
2. It adds that identity to the target environment (`--env`) as a plain member of kind `agent`
   (§4.3), signed by the maintainer who runs it, and re-encrypts the vault. No other environment
   changes, so the agent is a recipient of that environment only (§4.1).
3. It prints `BITFORT_IDENTITY` to stdout: an identity file with a comment that names the agent,
   its environment, that the key reads only, and the `member rm` command that revokes it, or
   under `--json` one object with `BITFORT_IDENTITY`, `name`, `env`, `roster_version` and
   `"read_only": true`. The signing key is never printed and is dropped with the identity, and the
   roster has `null` as the agent's `pq_pubkey` (§4.3), so no one can write a vault as the agent.
   `--read-write` puts the post-quantum key into the roster and prints `BITFORT_SIGN_IDENTITY` too (and
   `"read_only": false`). The guard of `identity new` applies and runs before the key exists:
   stdout on a terminal is refused without `--force`. Status lines and a warning go to stderr.

`bitfort init` writes a short block of instructions into `AGENTS.md` (Codex, Cursor, GitHub
Copilot), and into an existing `CLAUDE.md` that does not import it (Claude Code): run commands
through `bitfort run`, list names but do not print values, never write a value into a file or a
commit, and scan staged files before a commit. The block sits between `<!-- bitfort:start -->`
and `<!-- bitfort:end -->`, so a later command can replace it. It is guidance an agent reads, not
a control: the identity still decides what an agent can open.

An agent that runs a command through `bitfort run --redact` reads `[REDACTED:KEY]` where a
value was (§7). That keeps values out of the output it reads, and out of a transcript or a log.
It does not stop an agent that can run `bitfort run` without the flag, or `bitfort get`: the
identity decides what an agent can open, and redaction decides only what it reads by accident.

`bitfort member rm <name>` revokes the agent like any member (§8). A cloud agent does not share
the developer's keyring, so the environment boundary holds there. An agent that runs on the
developer's own machine, as the developer's user, gets only the protection the OS keyring gives
the developer's identity (§2), and that identity opens every environment the developer is a
member of. Run such an agent as another user or in a container that holds only its own identity.

A vault that a read-only agent writes is refused by every reader: it can encrypt to the
roster's public keys, and it cannot sign. It can still put back an older vault that a member
signed under the current roster version. Git history refuses that file when a commit
holds that version (§2, the older validly-signed `vault.enc` row), but the agent holds a
decryption key: it can decrypt that vault and encrypt the same signed payload again, which
makes a file that no commit holds. Every reader that opens the vault refuses that file too, since
it compares the signed payloads in the history (§4.4). A check with no identity cannot, so a CI
gate that must see it needs an identity that opens the vault. An agent added with `--read-write` is a member that writes, as any other: each vault
revision it writes carries its signature, and a reader resolves the author from the roster
(§4.4). The roster records no read-only role; read-only is which keys the holder has.

**What the mark of an agent says, and what it does not.** The roster marks each member as a
`person`, an `agent` or a `service` (§4.3), and `member list` shows it. `status`, `verify` and the
question of `resolve` show it after the name of the vault's signer, as in `signed by bot (agent)`.
The `--json` of `status` and `verify` gives it as `written_by_kind`, beside `written_by`. It comes
from the roster the vault was written for, as the name does. It is always shown there, `unknown`
included, and always right after the name: a name can hold parentheses, and without the kind a
member named `ada (person)` would show as a person.

- It is what a maintainer claims. The key does not prove it, and bitfort cannot check it: a person
  can use an agent's key, and an agent on a developer's machine uses the developer's key and shows
  as that person.
- It limits nothing. A marked key opens and signs what any other key of its role does, and no
  command refuses one for its kind. The environment and the keys that the holder has are the limits.
- Each environment has its own roster, so one key can have different marks in two environments.
- The signer line names who wrote the vault file last, not who last changed a value: a change of the
  members and `rotate` sign the vault again. The signature is inside the ciphertext, so with no key
  that opens the vault there is no signer to show.

If the secrets cannot be written after the roster changed, the command fails, says that the
agent is now a member whose key was not printed, and names the `member rm` command that removes
it.

---

## 8. Rotation and revocation

- `bitfort member rm` removes the recipient and re-encrypts, so the removed key cannot decrypt
  **future** `vault.enc` revisions.
- It acts on one environment. After the write it verifies the roster of every other one, listed in
  `config.toml` or on disk, and names each that holds a member with the same encryption key **or**
  signing key, with the command that removes that member there: the first key reads a vault, the
  second signs one. A member with the same name and other keys is reported in other words, because
  it can be somebody else. An environment that cannot be checked is reported as not checked, never
  skipped. The removal is written by then, so none of this changes the exit status. It reads the
  working tree only, not other branches, and it writes nothing in the other environments.
- It does **not** protect secrets already committed. `bitfort rotate` therefore:
  1. Re-encrypts the vault to the current roster with fresh ciphertext.
  2. Records a `rotated_at` timestamp in `config.toml`.
  3. Advises the operator to change the real credentials at their source and `bitfort set` the new
     values - the only true revocation for a leaked/removed-member scenario. (Changing the upstream
     values is a manual step; `rotate` does not prompt for them.)
- Documentation must state plainly: *removing a member is not the same as rotating a secret.*
- **CI identity rotation.** Because the CI identity's private key lives in a CI secret store
  (§3.1), treat it as the most exposed member: rotate it on a schedule and whenever a person with
  CI access leaves. Rotation = `member rm` the old CI key, `member add` a fresh one, update the CI
  secret. This is a routine op, not an incident.

### 8.1 Account recovery (lost laptop)

Private keys live in the OS keyring and are **not** backed up or escrowed - by design, there is
no vendor-held copy. Consequences and the supported flow:

- Losing the machine = losing that identity. The developer cannot decrypt until re-added.
- Recovery is a normal onboarding: the developer runs `bitfort keygen` on the new machine and a
  **maintainer** runs `bitfort member add` with the new key (and `member rm` the old one). No data
  is lost because secrets are re-encrypted to the new roster.
- The single point of failure is the **last maintainer**. If every maintainer loses their key,
  the vault is unrecoverable (this is the cost of no escrow). Mitigation: require >= 2 maintainers
  per environment; `init` warns when an environment has only one.

**macOS signing gotcha (pin the Developer ID from day one).** The macOS Keychain scopes item
access by the app's code signature. If we ship distribution builds and *later change the signing
identity*, users can lose access to keys already stored under the old signature and be forced to
re-add their identity. This is onboarding friction, not a security hole - the fallback is just the
recovery flow above (a maintainer re-adds them) - but it is avoidable. Choose a stable Developer ID
signing identity before the first public release and keep it constant across versions.

---

## 9. Binaries

### 9.1 One binary over one core

The workspace ships one executable over a single `bitfort-core` crate (no duplicated logic):

- **`bitfort` (CLI)** - thin `clap` binary. **No Tauri, no webview dependency.** This is the
  hot-path artifact: invoked on every `bitfort run`, in CI, in shell chains. It must load and run
  in bare/headless environments.

The CLI and the core link no GUI crate. On **Linux an executable that links a webview dynamically
links `webkit2gtk`/gtk**, resolved by the loader at startup, before `main()` runs. Such a binary
fails to load on a minimal CI container or headless server that lacks those libraries, which is
where `bitfort run` must work. A GUI, if one is ever built, is therefore a separate binary over
the same core, never a mode of the CLI. (macOS and Windows ship the webview with the OS, so this
matters only on Linux, and Linux/CI is a target.)

### 9.2 Desktop app

Out of scope. No desktop app is planned, and nothing in this workspace builds one. Revisit it only
on clear demand. The CLI is the only front end.

---

## 10. Free and open source

BitFort is free and open source. The CLI has no paid tier, no license token, and no server to
call.

---

## 11. Tech stack and crates

Verify latest compatible versions at implementation time (do not pin from memory).

| Concern | Choice |
|---|---|
| Language | Rust (workspace: `bitfort-core` lib, `bitfort` bin = **no webview dep**; see §9.1) |
| Encryption | `age` `pq` recipients (ML-KEM-768 + X25519 hybrid, `mlkem768x25519` stanzas) + ChaCha20-Poly1305, **ASCII-armored** output (§4.4); built without the `legacy` features (§3) |
| Signing | Ed25519 (`ed25519-dalek`) and SLH-DSA-SHA2-128s (`slh-dsa`, an exact version with the `zeroize` feature, because the key derivation uses a function that the crate does not document; a test vector pins the result) for the roster and the vault payload; `hkdf` for the derived key (§3) |
| Canonical signing bytes | RFC 8785 JCS (e.g. `serde_jcs`), domain-separated (§4.3) - not ad-hoc key sorting |
| Git history checks | shell out to `git log`/`git cat-file` (or `gix`) for anti-rollback + collision detection (§4.3, §4.5) |
| Key storage | `keyring` (keyring-rs) on dev machines; `BITFORT_IDENTITY` env / file for headless & CI (§3.1) |
| Secret hygiene | `zeroize` |
| CLI parsing | `clap` (derive) |
| Serialization | `serde` + `serde_json` + `toml` (signing uses the JCS path above, not `serde_json` default output) |
| Errors | `anyhow` (bins) / `thiserror` (core lib) |
| Signals (Unix) | `nix` or `signal-hook` |
| Tests | `cargo test`, `assert_cmd` + `tempfile` for CLI e2e, `insta` for format snapshots |

---

## 12. Open questions

Resolved in v0.2:
- ~~Multiple environments vs single vault~~ -> **multiple**, each a separate roster+vault for
  least privilege (§4.1).
- ~~Where the trust anchor is pinned~~ -> **`trust_anchor_fingerprint` in `config.toml`**, verified
  against the first roster of the present format and published out-of-band + optional signed Git tag
  (§5.1).
- ~~Invite exchange format~~ -> **copy/paste invite blob** (`keygen`/`member add`), `bfinvite3:`
  since 0.7.0 (§4.6).

Still open:
1. Custom Git **merge driver** for vaults: v1 ships `bitfort resolve` (manual); the `.gitattributes`
   hook (§4.5) is not written yet. Is an automatic driver worth it for v1, or v2?
2. `bitfort git-diff` textconv so `vault.enc` shows key-level (not ciphertext) diffs in review.
3. Should read paths default to `--strict` inside CI (detected via env) so tampering hard-fails
   without an explicit flag?
