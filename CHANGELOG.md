# Changelog

The changes to the `bitfort` binary in each release. A release candidate (`-rc.N`) is a test
build that comes before a stable release. The release workflow copies the section for a version
into that version's GitHub release notes.

## 0.7.0 - 2027-01-01

- **Every roster and every vault has a second signature that is post-quantum.** It is
  SLH-DSA-SHA2-128s (FIPS 205), next to the Ed25519 one, and both must verify. NIST deprecated Ed25519
  on 2026-12-30. The second key comes from the secret that an identity already has, so no member and no
  CI job needs a new identity.
- **A project that 0.6 or older started stays in its format until one maintainer of all environments
  runs `bitfort rotate --upgrade`.** This version reads and writes that format, so members on 0.6.2 can
  go on until then. 0.6.2 and older cannot open the project after it, so upgrade every member and every
  CI job first. `status`, `verify` and each command that writes say that the project is not upgraded.
  Follow https://bitfort.dev/docs/ci#upgrade-from-06-to-07.
- The upgrade changes the trust anchor. The new one starts with `bf3:` and names the person who ran the
  upgrade. Publish it, and change each `BITFORT_ANCHOR` pin: the old one is refused after the upgrade.
- After the upgrade, a member who joined earlier can read and cannot write until a maintainer adds
  their post-quantum key. The member runs `bitfort keygen` and sends the invite, and `member add` adds
  the key to their entry.
- The key fingerprint covers the third key and starts with `bfk2:`. `keygen` and `identity new` print
  the older one too. An invite starts with `bfinvite3:`. This version reads the older ones, and 0.6.2
  and older cannot read this one.
- A command that signs takes about 0.1 to 0.5 seconds longer for each signature, for the SLH-DSA
  signature. A command that reads does not.
- `zbus` is updated for a security advisory (RUSTSEC-2026-0752). It is about programs that offer a service
  on D-Bus. `bitfort` only calls the keyring there, so the advisory does not apply to it.

## 0.6.2 - 2026-12-30

- `member rm` names each other environment where the removed member still has access, with the command
  that removes them there. It changes one environment, and it said nothing about the others, so a
  person removed from `development` could keep `production` with no word about it. It also names a
  member with the same name and another key, and each environment that it could not check.
- The `git add` command that `init` prints includes `.gitignore` when no commit holds that file as it
  is. The command left it out, so a clone had no `.env*` rule, and a plaintext `.env` could be
  committed there. The commit that `init` offers to make already included it.
- `zbus`, `zvariant` and `curve25519-dalek` are updated for security advisories. The ones for `zbus`
  (RUSTSEC-2026-0740) and `zvariant` (RUSTSEC-2026-0741) are about the keyring on Linux: a message on
  D-Bus could cut `bitfort` off from the keyring, or use up its memory. The one for
  `curve25519-dalek` (RUSTSEC-2026-0620) is about code that the released binaries do not contain.

## 0.6.1 - 2026-12-29

- Commands are faster. Git questions that do not depend on each other are asked at the same time, so
  `run`, `get`, `list` and `verify` take about 18 ms in place of 30 ms on a Mac. `scan --staged`,
  `env list` and `list --all` read the Git index and the branches once for all environments. With
  three environments, `scan --staged` takes about 41 ms in place of 84 ms, and `env list` about 26 ms
  in place of 73 ms.
- The check of a long roster history is faster: each member key is parsed once. In a project with 40
  members and 40 roster versions, `get` takes about 120 ms in place of 180 ms.
- After an upgrade from 0.3, `rotate` names each other environment whose vault still has the 0.3
  format, with the command to run there, and `status` in such an environment gives it as the next
  step. A vault of that format can be a copy from another branch, and no command said that one was
  left.
- `rotate` checks the roster of every environment before it writes the 128-bit trust anchor, as
  `env add` does, and refuses when one does not verify. It checked its own environment only, and
  printed the anchor to publish.
- In a shallow clone, a command warns when Git has an open merge conflict in a vault of the same
  environment at another path. After a move of the project folder, the vault in the new folder does
  not hold the changes of the other side. A full clone already refuses.
- The Git commands in a message start with `git -C <folder>` when you are not in that folder. After a
  refusal with `--dir`, a pasted `git merge --abort` stopped the open merge of the repository you
  were in.
- The next step of `status` for a conflict in the roster includes the first command to run. In a
  rebase it did not show how to take the remote's side.
- The command that `member add --agent` suggests on a terminal works for a name that starts with `-`.
- A vault that changes while a command checks it is refused, and the message says to run the command
  again.
- When git ends before it has read its input, the command says so and gives git's reason. It could end
  with exit code 141 and no message. No value was printed then.

## 0.6.0 - 2026-12-29

- **Every member of a team and every CI job must upgrade together, before anyone changes the
  members.** The format of the roster changed. This version reads a roster of 0.5, and `member add`,
  `member rm`, `member mark` and `env add` write the new format, which 0.5.1 and older refuse. An
  older version does not see the new roster in the Git history. Someone who can push can put the last
  roster of 0.5 back, with a new vault signed by a member removed since then, and that version accepts
  both. A removed maintainer can also sign a roster of their own from the last one of 0.5, and that
  version accepts it.
- **When you upgrade, and before you remove a maintainer, run `bitfort verify --strict` and
  `bitfort member list` of this version in each environment, and compare the name, the role and the key
  fingerprint of each member with the ones you expect.** Whoever signed a roster chose the names in it.
  A maintainer can have committed a roster of the new format that 0.5 did not see. If the team removed
  them with 0.5 since then, their roster counts as the first one. This version then refuses the team's
  roster, and accepts theirs if they push it.
- The roster says what holds the key of each member: `person`, `agent`, `service` or `unknown`. A
  maintainer signs it. `member list` shows it, and `status`, `verify` and `resolve` show it after the
  name of the member who signed the vault, as in `signed by bot (agent)`. It limits nothing, and
  bitfort cannot check it. Members of an existing project are `unknown` until a maintainer marks them.
  `init`, `env add` and `member add` print the kind that they signed.
- `bitfort member mark <kind> <name>...` says what holds the key of one or more members.
- An invite says what holds its key, and starts with `bfinvite2:`. It says `person` for a key in the
  keyring, and `service` for one from `identity new`, a variable or an identity file. `--kind` on
  `keygen`, `identity new`, `member add` and `init` replaces it. This version also reads the invites
  of older versions.
- **A script that reads `member list` must change.** A line that does not go to a terminal is now
  `fingerprint  role  kind  name`. With `--json`, each member has `kind`, and the roster has
  `signed_at` and `signed_by`. `status --json` and `verify --json` have `written_by_kind`.
- The signed part of the roster names the maintainer who signed it, and only the signature of that
  maintainer verifies. Another maintainer could put their own signature in its place, and every check
  passed.
- A signed roster of a later format that this version cannot read counts in the checks of the Git
  history. An older roster put back over it is refused, and so is a second one that a removed
  maintainer signed.

## 0.5.1 - 2026-12-28

- The crates that `bitfort` is built from are updated where a security advisory or a withdrawn
  version had a fix, among them `serde_json`, `p521`, `rustix` and `zbus`. No file format and no
  command changes. The advisory for `zbus` (RUSTSEC-2026-0724) is about the keyring on Linux:
  another program on the same D-Bus could make `bitfort` fail to reach the keyring.
  The ones for `serde_json` and `p521` are about code that `bitfort` does not use.

## 0.5.0 - 2026-12-27

- **Every member of a team and every CI job must upgrade together, and the trust anchor changes.**
  It has 128 bits instead of 64: `bf2:` and 32 hex digits, or 12 words. This version reads a project
  with the 64-bit anchor. `bitfort rotate` and `bitfort env add` save the 128-bit one and print it,
  and 0.4.0 and older then cannot open the project. Publish the new anchor and set `BITFORT_ANCHOR`
  to it in CI: a pin with the old anchor is refused after the change, and a pin with the new one
  works before it too. Once the Git history holds the 128-bit anchor, a `config.toml` with the
  64-bit one is refused. With 64 bits, someone who could push and found a key pair with the same
  anchor, in about 2^64 attempts, could replace the whole `.bitfort` folder and pass the check of the
  anchor and of the pin.
- The key fingerprint that `keygen` and `member list` print, also with `--json`, covers both public
  keys of a member and has 128 bits: `bfk1:` and 32 hex digits. The old one covered only the encryption
  key, so a person who compared it did not see that the signing key in an invite was replaced. On a
  terminal, `keygen` calls it `fingerprint` instead of `enc key`. No file holds it, and no command
  checks it. A script that compares the old value must change.
- A command that writes a vault refuses when the files of the environment changed after it read them,
  and writes nothing. While `set KEY` waited for a value, or `resolve` for an answer, another terminal
  could change the vault. The waiting command then wrote what it had read before: a secret set in that
  time was lost with no message, and after a `member rm` the vault was encrypted to the removed member
  again. Run the refused command again. `rotate` and `env add` no longer drop an environment that
  another command added to `config.toml` while they ran.
- When one branch moved the project folder and the other changed the vault, Git can stop the merge at
  the old path and leave the vault of the first branch at the new one. `get` and `run` then gave the
  values from before the other branch changed them, and `resolve` found nothing to do. Every command
  that opens the vault now refuses until the conflict is settled, and prints the steps.
- While a merge is open, every command that reads the roster refuses when the `MERGE_HEAD` file of Git
  is damaged and names no commit. The other side of the merge was not read before, so a roster that it
  replaced was accepted. The same applies when the Git directory cannot be read.
- A commit with copies of the project in very many folders no longer stops every command. From about
  13,000 folders on macOS and 26,000 on Linux, reading the history failed with "git did not run", also
  after a later commit removed them.
- A command with no `--env` prints a warning when `default_env` in `config.toml` changed since your
  last command in the same clone. The file is not signed, so someone who can push could send your
  `bitfort run` to another environment that you are a member of, with no message.
- `list --all` and `env list` also show an environment that has files on disk and is not in
  `config.toml`, and mark it. They left it out with no message. In the JSON output, `list --all` has a
  new field `unlisted`, and each environment of `env list` has a new field `listed`. `env add` now
  verifies such an environment too before it writes.
- A signal that ends `bitfort` while a hidden prompt waits, such as `kill`, puts the terminal back
  first. The terminal kept its echo off, so it did not show what was typed next.
- The command that `member rm` and `member add --agent` print to remove a member works for a name
  with spaces, with characters that the shell acts on, or with `-` at its start.
- A command that a message prints names the environment that the message is about, with `--env`, and the
  project with `--dir` where the current folder does not find it. `bitfort --env production get` could
  tell you to run `bitfort rotate`, which signed the vault of the default environment, and `run` could
  tell you to run `bitfort unset` there.
- A `git` command that a message prints acts on the named path only. A folder name with characters
  that the shell or Git acts on could make a pasted command run something else or change a file of
  another project in the repository. This is so in 0.4.0 and older: read such a command before you
  paste it there. For a name with a backslash or an invisible character, a printed command, also a
  `bitfort` one, now shows a placeholder such as `<PATH>`.

## 0.4.0 - 2026-12-26

- **Every member of a team and every CI job must upgrade to 0.4.0 together.** The format of
  `vault.enc` changed. 0.4.0 reads a vault that 0.3 wrote, and the next command that writes the vault
  saves the new format, which 0.3.1 and older cannot open. Once the Git history of an environment
  holds a vault in the new format, 0.4.0 refuses one in the old format there. After the upgrade, check
  with `git log` that your team made the last change to each vault, then run `bitfort rotate` in each
  environment and commit, so that this protection starts. To merge a branch
  that still has a 0.3 vault, run `bitfort rotate` on that branch first. When only members who have
  left wrote the new format, `rotate` signs a vault in the old one, with a warning.
- A vault says which roster it was written for, not only the version of that roster. Two branches can
  each hold a roster of the same version, one that removed a member and one that did not. Someone who
  could push, with no key, could copy the vault of the first branch to the second. It opened there,
  `verify --strict` passed, and the next `bitfort set` encrypted the secrets to the removed member.
- A second roster signed from the one before a removal is refused. A maintainer who was removed
  could still sign one with good signatures, add a key of their own, set their own values, and push
  it over the team's: `run` and `get` gave their values, `verify --strict` passed, also with
  `BITFORT_ANCHOR` set, and they could read what the team wrote later. Every command that reads the
  roster now compares it with every other roster in the Git history that follows the same one, and
  accepts only the one that was committed first, whatever versions the two lines have reached. After
  you take the later one out with `git revert`, a maintainer checks the values and runs
  `bitfort rotate`.
- When a merge joined two rosters of one version, Git shows no order, and every command refuses
  both. This includes a merge of two member changes that was settled by keeping one side. Reset the
  branch to the commit before the merge, and make the other change again. While the merge is open,
  every command refuses already and prints the steps to redo it as a rebase. An environment that was
  deleted and created again under the same name is refused too.
- A next roster that is only in a committed `chain.json` counts as a newer version.
- `resolve` refuses when the other side of a merge, squash, rebase or cherry-pick was made on another
  roster of the same version. When someone settled `keys.json` with one side first, `resolve` merged
  the vault and encrypted the secrets of both sides to the members of that one, so a member whom the
  other side removed could read a secret set after the removal. It also refuses when git does not
  record the commit of the other side, as after `git stash pop`, `git am` or
  `git cherry-pick --no-commit`: take the vault from `HEAD`, and run your `bitfort set` commands
  again.
- A merge can no longer drop the vault changes of one side without a word. With a `binary` or
  `-merge` rule in `.gitattributes`, or `merge.default=binary` in the git config, Git keeps one
  side of `vault.enc` and leaves no conflict markers. `resolve` said that the vault had already been
  resolved, and after the commit a rotated secret had its old value again, a removed one was back,
  and `verify --strict` passed. `resolve` now merges such a vault, and commands that read it refuse
  it until then. Every command also refuses a `merge` rule on `keys.json`, `chain.json` or
  `vault.enc`. If your project has one, remove it, or use `-diff` to hide the diff only, and check
  the values: a merge that was already committed is not found.
- The refusal of a Git attributes rule on the signed files says so, also for `filter`, `ident` and
  `working-tree-encoding`. It said that the roster verification failed.
- A paste of several lines at the prompt of `bitfort set KEY` is refused, and nothing is stored. The
  prompt took the first line and left the others in the terminal, where the shell ran them as
  commands and saved them in its history file. If you pasted a private key this way, delete those
  lines from the history file, and replace the key. `bitfort set KEY < FILE` stores such a value.
- When `set KEY` asks to overwrite a secret, it does not show the answer, and it discards a paste. A
  value that was pasted at that question showed on the terminal, and the shell got the lines after the
  first.
- An empty answer at that prompt changes nothing. It replaced the secret with an empty value.
  `bitfort set KEY=` still stores one. Ctrl-C at the prompt turns the echo of the terminal back on.
- `status` tells you how to get access when you cannot open the vault. It said "all set". `run`,
  `get` and `list` say `you are not a member of 'development', so its vault does not open`, before
  the message that they had.
- `list --all` shows which environment holds which key.
- On a terminal, `resolve` asks which side to keep for each key that both sides changed, and shows who
  signed each side. `--ours` and `--theirs` still take one side for all of them.
- `keygen --invite` prints only the invite, and `member add -` reads one from a pipe. An invite with
  line breaks in it is accepted, and one that was cut says that it is not complete.
- On a terminal, `init` ends with the commands to run next, and the commands that write show what
  they did as `status` does. Text in a pipe and JSON are the same as before, except the messages
  named here.
- Text that a repository file chooses is printed with no control characters: the names in a
  `keys.json` or a vault that does not verify, the time in a vault, and what the message about a
  damaged file quotes from it. A control character in the project id or the anchor of `config.toml`
  is an error. Someone who can push could change what the terminal showed for `status`, `verify` and
  `env list`.
- `bitfort --help` groups the commands by task. The help and the lines of `status` fit a terminal
  of 80 columns.
- The command that a refused `set`, `unset` or `member rm` suggests keeps your `--env` and `--dir`. It
  left them out, so it acted on the default environment.
- A name that does not exist gives the nearest one that does, for secrets, environments and
  members.
- The color and symbols of an error follow standard error. They followed standard output, so
  `bitfort get KEY | cat` gave a plain one.

## 0.3.1 - 2026-12-25

- Commits with old dates can no longer hide a newer `keys.json` or the first `config.toml` from a
  clone that ran bitfort before. bitfort keeps what it read of the Git history in the git
  directory. After a push of seven or more commits dated before the ones they were built on, it
  dropped files that were still in the history. A removed maintainer who could still push could
  put back the roster from before the removal with a vault they signed, and someone who was never
  a member could replace the whole `.bitfort` with their own: `run` and `get` gave their values,
  and `verify --strict` passed. A new clone refused both. What an earlier version kept of these
  files is not used, so the first command in each clone reads them from the history again.

## 0.3.0 - 2026-12-25

- A `.bitfort` replaced by another project is refused. Someone who could push and had no key could
  delete `.bitfort`, run `init` with a key of their own, add your CI identity from the public keys
  in `keys.json`, and set their own values. After a merge, `run` gave those values and
  `verify --strict` passed. Every command that reads the roster now compares the trust anchor and
  the project id in `config.toml` with the first ones committed in the Git history. After you take
  such a change out with `git revert`, the vault check says that the vault repeats an older version:
  a maintainer checks the values and runs `bitfort rotate`.
- `BITFORT_ANCHOR` pins the trust anchor from outside the repository, also in a shallow clone.
  Set it to the anchor, or to `<trust anchor>/<project id>`, and every command that reads the
  roster refuses a project that does not match. An empty value is an error. `verify` prints
  whether the pin is set, and `verify --json` has `anchor_pinned`.
- A project that your team started again in the same folder is refused too, and so is one that two
  branches each started before they were merged. Set `BITFORT_ANCHOR` to the
  `<trust anchor>/<project id>` you want, on each machine and in CI.
- An older vault that someone decrypted and encrypted again is now refused. Anyone who can open the
  vault, a read-only agent included, could take an older `vault.enc` from the history, encrypt the
  same signed contents to the same members, and commit the result: `run` and `get` gave the older
  values, and `verify --strict` passed. A command that opens the vault now also opens the earlier
  vaults in the Git history, and refuses one whose signed contents a later commit replaced. The
  first read after a vault changes opens the earlier vaults once. Later reads use what it kept in
  the git directory: hashes of the encrypted files, never of their contents.
- `verify` and `status` say when no identity opened the vault that they did not check for such a
  file, and `--json` gives `"encrypted_again_checked": false`. `verify --strict` still passes there.
  In `--json`, a vault refused as an older one has a new field, `"encrypted_again"`.
- A vault is dated at least one second after the vault it was changed from, so two changes in one
  second do not get the same signature.

## 0.2.3 - 2026-12-21

- `verify` gives the way out for a `keys.json` with Git conflict markers, as the other commands
  do: it says that two membership changes met, gives the steps of the rebase, and names the
  command to run first. It said only that the file holds conflict markers. The `--json` output
  does not change.
- `git` no longer gets `BITFORT_IDENTITY`, `BITFORT_SIGN_IDENTITY` or `BITFORT_IDENTITY_FILE`
  from a bitfort command, and so neither do the programs that Git starts from your config, such
  as `core.fsmonitor`, a filter or a pager. Every command passed them on, and Git's own
  fsmonitor daemon kept them after bitfort exited. Only `run` removed them, from its command.
  When `init` makes its first commit on a terminal and a pre-commit hook runs `bitfort scan
  --staged`, that hook now needs the OS keyring: with the variables alone the commit fails, and
  `init` prints the `git commit` line to run yourself.
- The pre-commit hook that `bitfort hook install` writes no longer runs a `bitfort` from a
  relative `PATH` entry when the binary that installed it is gone. Git runs the hook at the top of
  the repository, so an entry such as `node_modules/.bin` or `.` ran a `bitfort` that the
  repository held, and the commit went through unscanned. The hook now looks in the absolute
  entries only. A hook from an earlier version keeps the old fallback: run `bitfort hook install`,
  then the `rm` and `hook install` line it prints, to replace it.
- A branch merged with `git merge -s ours` can no longer hide a new vault. Someone who could push
  copied the new vault from a pull request onto a branch that never held the older vault, merged
  that branch with `-s ours`, which changes nothing, and once the pull request was squash- or
  rebase-merged, put the older vault back: `get` printed the older values and `verify --strict`
  passed. What came before a vault is now read from the history of the commit that holds the
  older vault, which no later commit can change. A merge that leaves a branch's vault out now
  counts as replacing it, so that vault committed later is refused, also when the vault was moved
  to another folder before the merge and written back after it. After a merge of such a copy,
  the new vault itself is refused, with no newer vault to restore, until a member runs
  `bitfort rotate`.

## 0.2.2 - 2026-12-21

- A command that reads a `keys.json`, `chain.json` or `vault.enc` with Git conflict markers in it
  now says the file holds conflict markers. It said `serialization failed: expected , or }` or
  `decryption failed: DecodeError: Invalid symbol 60`. For a roster, it says that two membership
  changes met and gives the way out: abort the merge, pull with `--rebase`, keep the remote's
  side of the environment folder and repeat your own change. For a vault, it names
  `bitfort resolve`, and `status` says the same.
- When one side of a vault conflict was written for an older roster, `resolve` no longer names
  `bitfort rotate`, which fails on a file with conflict markers. In a merge or a rebase it says
  whether that commit is yours and gives the same way out. A merge would keep your commit as a
  parent, and a push would give its values to every member of the older roster, a member removed
  since included.
- `status` asks Git whether it ignores `.env`, `.env.local` and each other `.env*` file in the
  project root, and names each one Git does not ignore. It read only the text of the root
  `.gitignore`, so it said `.env` was ignored when a later `!.env` line, a space before `.env*`,
  or a `.gitignore` over 100 MiB (Git skips such a file) let Git commit it. It also warned when a
  rule elsewhere ignored `.env`: `/.env*`, a parent folder's `.gitignore`, `.git/info/exclude` or
  `core.excludesFile`. Outside a Git repository it no longer checks; in `status --json`,
  `dotenv_gitignored` is then null.
- `init` also adds `.env*` to `.gitignore` when the file has the line but Git still does not
  ignore `.env` or `.env.local`.
- `status` marks each `.env*` file that Git tracks as a failure, whatever it holds, and says to
  run `git rm --cached`. It marked only a file that held a vault value, so a committed `.env`
  with other values showed as gitignored. A template such as `.env.example` is marked only when
  it holds a vault value.
- `status`, `init` and `import` read a `.env*` file, an `AGENTS.md` or a `CLAUDE.md` up to
  16 MiB. On Linux, a repository could commit one of them as a link to `/proc/self/pagemap`,
  which does not end, and the command read it until it ran out of memory. `status` now names
  such a file as one it cannot read, `init` leaves it alone, and `import` stops.
- The import command that `status` suggests now works from where `status` ran. From a subfolder
  it named the root `.env` by its name alone, so the command imported the subfolder's `.env`;
  with `--dir`, it left `--dir` out. It now names the file by its full path from anywhere but
  the project root, and keeps `--dir`. The `git rm --cached` command it suggests for a committed
  `.env` file names the file the same way.
- bitfort runs `git`, and `import --from dotenvx` runs `dotenvx`, only from a directory that
  `PATH` gives by its full path, and warns about a relative entry that holds the one a shell would
  run. With a relative entry such as `node_modules/.bin` on `PATH`, every command ran the
  repository's `git`, which answers the rollback checks, and `import --from dotenvx` ran the
  repository's `dotenvx` and stored what it printed.
- `import --from dotenvx` stops on a value that starts with `op://` or `bw://`. dotenvx 2.x read
  such a value from your 1Password or Bitwarden, so a file from a repository could copy one of
  your secrets into the vault.
- `import --from dotenvx` no longer lets dotenvx take a private key from your OS keychain,
  1Password, Bitwarden, dotenvx Armor or dotenvx Ops. dotenvx found such a key by the public key
  in the file, so a file from a repository, encrypted to your public key, decrypted with no
  question and ran any `$(...)` in its values. Give the key in the `.env.keys` beside the
  file, or as the `DOTENV_PRIVATE_KEY` variable for the file, such as
  `DOTENV_PRIVATE_KEY_PRODUCTION`.
- `import --from dotenvx` runs dotenvx in an empty folder that it makes for the run, not in the
  folder of the file, and needs dotenvx 1.56.0 or later. dotenvx 1.30 to 1.72 ran a program from
  the repository's `node_modules` there. dotenvx before 1.55.0 put the file's path into a shell
  command line, where a folder name could run a command, and dotenvx 1.55 took the file's private
  key from dotenvx Ops whatever the environment said, so a command in an encrypted value ran.
- An older `vault.enc` put back in the commit that moves or renames the project folder, or that
  replaces the folder with a submodule, is refused. bitfort reads the vault's history at every
  path where the project was committed, in the repository and in each one that holds it as a
  submodule. 0.2.1 read it only at the project's current path, so `get` printed the older values
  and `verify --strict` passed.
- When you make a project folder into a submodule, every command refuses its vault until you run
  `bitfort rotate`, because the repository around the submodule shows the vault removed.
- bitfort reads the vault's history from git's trees, so a path with a newline in it is read
  too, and on macOS so is a folder name that a commit holds decomposed (as a commit made on
  Linux can). Commands such as `set`, `get`, `run` and `verify` now work in a project folder
  whose path holds a newline; 0.2.1 refused them. `resolve` still refuses there.

## 0.2.1 - 2026-12-20

Fixes for problems found in 0.2.0. If your CI runs `verify --strict` without an identity, it now
fails when an older vault is put back, as it already did with one.

- `verify --strict` and `status` now see an older `vault.enc` put back with no identity, or with
  one that holds no seat, as a CI gate usually runs. 0.2.0 checked it only for a vault it could
  open, so `verify --strict` passed and `status` said all set. The check reads the encrypted file
  and the Git history and needs no key.
- In a repository with no commits yet, `status` says to commit `.bitfort`. It said "not a git
  repository" and to run `git init`.
- Every command refuses a `keys.json`, `chain.json` or `vault.enc` that is a symbolic link. A
  commit that made one a link to a pipe or to `/dev/zero` made every command that read the file
  hang.
- `scan`, `status` and `run --redact` refuse a `.bitfort/scan-ignore` that is a symbolic link or
  not a regular file. `status` and `init` do not follow a root `.gitignore` that is a symbolic
  link, as git does not. A commit that made either file a link to a pipe made those commands
  hang, the pre-commit hook included. A `scan-ignore` linked to a file outside the repository
  made every scan print that file's lines as the keys it skips, and `status` said that a linked
  `.gitignore` ignored `.env`, which git did not.
- The `safe.directory` caution starts on its own line. It ran into the path at the end of git's
  advice.
- The CLI reference describes `verify` in a shallow clone as 0.2.0 does it: it reads the history
  the clone holds and fails on a downgrade that history shows. It also describes the vault replay
  check in `verify`, and the warning `rotate` gives when it re-signs a repeated vault.

## 0.2.0 - 2026-12-20

Rollback protection now covers more ways to bring back an older roster or vault, and every
command refuses a few repository states that hid history from it. If your CI checks the
repository out as another user, read the first item before you upgrade.

- A repository that git will not read now stops every command. Before, bitfort treated it as no
  repository and only warned. In a container whose checkout belongs to another user, which is
  common in CI, add `git config --global --add safe.directory <path>` for that checkout. Add it
  only for a repository that you or your CI created: git runs commands that a repository's
  config names. (#41, #45)
- An older `vault.enc` put back under the current roster is refused: every read and write checks
  that no later commit in HEAD's history replaced that version, and the message names the commit
  to restore. `rotate` re-signs such a vault on purpose, with a warning. `resolve` checks both
  sides of a merge the same way and names each key whose value the other side changed.
  `status --json` reports `newer_in`, `removed_in` or `replaced_in`. (#43)
- The roster check reads every path a roster was ever committed at, in the repository and in
  each repository that holds it as a submodule. A copy of `.bitfort/` in another folder, a link
  or a submodule in place of the project no longer brings back an older roster. Only a roster
  that a current maintainer signed raises the version a roster must reach, so a removed
  maintainer can no longer stop every command with a roster of a huge version number. (#42)
- New refusals, each with the command that repairs it: a `.bitfort`, `environments` or
  environment folder that is a link, holds a `.git`, or is spelled another way on disk or in the
  index; a `.gitattributes` rule that converts `keys.json`, `chain.json` or `vault.enc`; one of
  those files that git stores in another form than the file on disk; a second `.bitfort/` with
  the same project id in the repository; a `config.toml` that is larger than 64 KiB or is not a
  regular file. (#42, #44)
- The default branch (`origin/HEAD`, else `main`, else `master`) is read by its exact name. In a
  clone whose remote has another name, a pushed tag named `refs/remotes/origin/HEAD` no longer
  stands in for it. (#46)
- Error messages escape direction overrides and invisible characters in the paths and names they
  show, so a folder name cannot make a message read as another one. (#45)
- Commands are fast again on long histories: what the history walks find is kept in
  `.git/bitfort/history`. On a repository of 83,000 commits a repeated `bitfort run` takes about
  0.04 s. The first run in a fresh clone or in CI reads the whole history once, 1.7 s at that
  size. (#46)
- The package homepage is bitfort.dev. (#39)

## 0.1.0 - 2026-12-17

The first stable release. It holds every change in the release candidates below, and
`brew install 9bits-labs/tap/bitfort` installs it. The commands are the same as in 0.1.0-rc.5.

## 0.1.0-rc.5 - 2026-12-17

- The macOS binaries are signed with the 9bits LLC Developer ID and notarized by Apple, so macOS
  also runs a copy downloaded with a web browser. In 0.1.0-rc.4 they were signed but not
  notarized. The commands do not change.

## 0.1.0-rc.4 - 2026-12-17

- `bitfort import --from dotenvx <file>` moves a file that dotenvx encrypted into the vault. It
  runs `dotenvx get` and stores the values that `dotenvx run` gives the app. A plain
  `bitfort import` of such a file now stops, where it stored the ciphertext as the values. (#31)
- Before dotenvx decrypts with a `.env.keys` that git does not track, `import --from dotenvx`
  shows the key file's path and asks whether it is yours; off a terminal, add `--yes`. It stops
  when any repository above the folder tracks that key file, when the file or its key file is a
  symbolic link, and when the file's path has a comma or ends in white space. The command that a
  plain `import` suggests for a dotenvx file now keeps `--env` and `--dir`. (#32)
- Every git call that bitfort makes refuses a bare repository it finds in a folder, so a
  repository cannot plant one for git to read in place of `.git`. (#32)

## 0.1.0-rc.3 - 2026-12-06

- `bitfort run --redact` replaces each secret value in the command's piped output with
  `[REDACTED:KEY]`, for output that an AI agent or a log reads. (#18)
- `bitfort init` writes a short block of rules for coding agents into `AGENTS.md`, and into an
  existing `CLAUDE.md` that does not import `AGENTS.md`. `--no-agents-md` skips it. (#19)
- `bitfort status` checks the plaintext `.env` files in the project root against the vaults you
  can open. It names a file that still holds a vault value, and the keys a file has that no vault
  holds. (#20)

## 0.1.0-rc.2 - 2026-12-05

- The vault is encrypted to post-quantum keys: age's hybrid of ML-KEM-768 and X25519. A key or
  a vault from 0.1.0-rc.1 is refused; make a new identity and a new project. (#15)
- `BITFORT_IDENTITY` alone is a read-only identity. `bitfort member add --agent` prints a
  read-only key by default, and `--read-write` also prints the signing key. (#14)
- `bitfort scan --staged` finds vault values in the files staged for a commit, and
  `bitfort hook install` runs it as a Git pre-commit hook. (#13)
- `status`, `verify`, `get` and `run` refuse a vault that is not addressed to a member the
  roster lists. A member's key has one accepted encoding, so a second copy of the key cannot hold
  a seat that `member rm` leaves behind. (#13)

## 0.1.0-rc.1 - 2026-11-27

The first release candidate, with these commands: `init`, `keygen`, `identity new`, `status`,
`set`, `get`, `unset`, `list`, `import`, `export`, `run`, `verify`, `anchor`, `member add` (also
`--agent`), `member rm`, `member list`, `rotate`, `env add`, `env list`, `resolve`, `completions`
and `man`. The release has archives for macOS (Apple silicon and Intel) and Linux (x86_64 and
arm64, static), each with a build attestation.
