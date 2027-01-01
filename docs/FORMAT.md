# BitFort on-disk format

Everything BitFort writes, at the byte level, so another implementation can read and write the
same files. [`SPEC.md`](SPEC.md) explains why the format is shaped this way and what the
verification model promises; this page is the part a compatible implementation has to match
exactly.

The vectors at the end are generated, never hand written, and pinned by the `format_vectors`
module in `crates/core/src/vault.rs`. An accidental change to a signed byte fails that test. A
deliberate one is made by rerunning the generator, so the vector diff on this page is the thing
to review, not only a green test run.

## Layout

```
.bitfort/
├── config.toml                 # project settings
└── environments/<env>/
    ├── keys.json               # the signed roster
    ├── chain.json              # every predecessor roster, in order
    └── vault.enc               # ASCII-armored age ciphertext
```

`<env>` is a single path component of ASCII letters, digits, `-` or `_`. It is validated when
`config.toml` is parsed, not only when an environment is created, because the name is joined
under `environments/` to build every path above.

`keys.json` and `chain.json` are written as pretty-printed JSON with a trailing newline. That
encoding is free: signatures are checked over recomputed canonical bytes, never over the file as
it sits on disk, so an implementation may write compact JSON and this one still verifies it.

## Encodings

| Thing | Form |
|---|---|
| Encryption public key | `age1pq1...`, the age post-quantum recipient string (1,959 characters) |
| Signing public key | `ed25519:` + standard base64 (with padding) of the 32-byte key |
| Post-quantum signing public key | `slh-dsa-sha2-128s:` + standard base64 (with padding) of the 32-byte key |
| Signature | standard base64 of the 64-byte Ed25519 signature, or of the 7,856-byte SLH-DSA-SHA2-128s one |
| Key fingerprint | `bfk2:` + hex of the first 16 bytes of `SHA-256("bitfort-member-key-v2\n" ‖ enc_pubkey ‖ "\|" ‖ sign_pubkey ‖ "\|" ‖ pq_pubkey)`; no file holds it |
| Key fingerprint without a `pq_pubkey` | `bfk1:` + hex of the first 16 bytes of `SHA-256("bitfort-member-key-v1\n" ‖ enc_pubkey ‖ "\|" ‖ sign_pubkey)` |
| Trust anchor | `bf3:` + hex of the first 16 bytes of `SHA-256("bitfort-anchor-v3\n" ‖ enc_pubkey ‖ "\|" ‖ sign_pubkey ‖ "\|" ‖ pq_pubkey)` |
| Roster digest | hex of `SHA-256(roster signing bytes)`, all 32 bytes |
| Timestamps | RFC 3339 UTC, `YYYY-MM-DDThh:mm:ssZ` |

`config.toml` of schema 2 has the anchor over two keys: `bf2:` + hex of the first 16 bytes of
`SHA-256(enc_pubkey ‖ "|" ‖ sign_pubkey)`. The one of schema 1 has its short form: `bf1:` + hex of the
first 8 bytes of the same digest.

The anchor hashes the public keys with a `|` between them, so the fields cannot be re-split, and so
a signature that the anchor vouches for requires the matching signing private keys.

**The post-quantum key comes from the Ed25519 seed.** HKDF-SHA-256 with the 32-byte seed as input, no
salt and the info `bitfort-slh-dsa-sha2-128s-v1` gives 48 bytes: `SK.seed`, `SK.prf` and `PK.seed` of
FIPS 205, 16 bytes each, in this order. An implementation that derives another key makes signatures
that no roster accepts for that member.

## Rules that apply to every file

- **Objects are closed.** Every JSON object here is parsed with unknown fields rejected. An
  implementation that adds an extension field writes a file this one refuses.
- **`schema_version` is a ceiling, not a hint.** Each file carries one, and a value above the
  version the reader knows (1 for `chain.json`, 3 for the other files) is refused rather than
  parsed on a best-effort basis. [`SPEC.md`](SPEC.md) §4.6 has the rules for reading an older one.
- **Signatures are verified strictly.** Ed25519 verification rejects small-order keys and
  non-canonical encodings. An implementation using a permissive verifier would accept
  signatures this one refuses. SLH-DSA verification is the pure form of FIPS 205 with the context
  string `bitfort-pq-v1`.

## Signing bytes

Every signature in BitFort is over the same construction:

```
signing_bytes = domain_tag ‖ RFC8785_JCS(signing_view)
```

- `domain_tag` is `bitfort-roster-v1\n` for a roster and `bitfort-vault-v1\n` for a vault
  payload. The tags differ so a signature over one payload can never verify over the other.
- `RFC8785_JCS` is JSON Canonicalization Scheme: keys sorted by UTF-16 code unit, no
  insignificant whitespace, shortest-form numbers.
- `signing_view` is the payload with its signature fields removed, and nothing else.

Inside a signed payload, a field is never conditionally serialized: presence must not depend on
value, or the bytes move. `prev_digest` is the case to watch, and it is serialized as `null` at
version 1. (Outside the signed payloads this does not apply: `config.toml` omits `rotated_at`
until the first rotation, and nothing signs that file.)

A verifier rebuilds these bytes from the fields it read and checks the signature over them.
Both signatures are deterministic (SLH-DSA without its optional randomness), so the same key over the
same bytes always yields the same signature, which is why the vectors below can pin one.

## `config.toml`

Fields, in declaration order rather than on-disk order:

```toml
schema_version           = 3
project_id               = "00112233445566778899aabbccddeeff"
default_env              = "development"
environments             = ["development"]
trust_anchor_fingerprint = "bf3:240ba7d1394067b9b529472329660312"
# rotated_at            = "2026-01-02T03:04:05Z"   # written by `rotate`; absent until then
```

`schema_version` says which form the anchor has: 1 for `bf1:`, 2 for `bf2:`, 3 for `bf3:`. A reader
refuses a file where the two do not agree, and a `bf3:` anchor beside a roster of a lower schema than 3.

`project_id` is 32 hex characters over 16 random bytes. Nothing signs this file; `project_id`
appears inside every signed payload, and that is what binds a vault to one project.

## `keys.json`

A field list, not a byte layout:

```json
{
  "schema_version": 3,
  "project_id": "00112233445566778899aabbccddeeff",
  "env": "development",
  "roster_version": 1,
  "prev_digest": null,
  "signed_at": "2026-01-02T03:04:05Z",
  "signed_by": "ed25519:...",
  "members": [
    {
      "name": "ada",
      "enc_pubkey": "age1pq1...",
      "sign_pubkey": "ed25519:...",
      "pq_pubkey": "slh-dsa-sha2-128s:...",
      "role": "maintainer",
      "kind": "person",
      "added_by": "ada",
      "added_at": "2026-01-02T03:04:05Z"
    }
  ],
  "signatures": [
    { "signer": "ada", "sign_pubkey": "ed25519:...", "signature": "..." },
    { "signer": "ada", "sign_pubkey": "slh-dsa-sha2-128s:...", "signature": "..." }
  ]
}
```

- `role` is `member` or `maintainer`, lowercase.
- `kind` says what holds the key: `person`, `agent`, `service` or `unknown`. A reader accepts any
  1 to 32 lowercase letters (a-z), and signs a kind it does not know again as it is.
- `signed_at` has exactly the form in the table above. It is a claim of the signer, and no check
  uses it.
- `signed_by` is the `sign_pubkey` of the maintainer who signed. Only signatures by the keys of this
  member verify the roster.
- `pq_pubkey` is a key or `null`, and every member has the field. `null` says that the roster does not
  have the key, and such a member signs nothing. At least one maintainer has a key, and two members
  never have the same one.
- `name` is printable ASCII (U+0020 to U+007E), at most 64 characters. It travels inside the
  signed bytes and is printed back, so a control character in it would forge a row in a listing.
- `prev_digest` is `null` at version 1 and the predecessor's roster digest afterwards.
- `signatures` is the only field outside the signing view. It has exactly two entries: the Ed25519
  one, then the SLH-DSA one, by the two keys of one member, over the same signing bytes. Both must
  verify. A reader takes the key of the second one from the `pq_pubkey` of that member in the
  predecessor, and refuses an entry that names another. `signer` is a display label.

The signing view is every field except `signatures`.

A roster of schema 2 has no `pq_pubkey` and one signature, the Ed25519 one. It is read, and written
only in a project that has no roster of schema 3. The first roster of schema 3 in a project of an older
schema has a predecessor with no post-quantum key: the member who signs it is a maintainer there, and
the three keys of that member in the new roster give the `bf3:` anchor.

A roster of schema 1 has no `kind`, `signed_at` or `signed_by` either, and any maintainer of its
predecessor may have signed it. It is read and no longer written. A file is refused when a roster has a
field of a later schema, also as `null`, when it lacks one of its own, and when it has a lower schema
than its predecessor.

## `chain.json`

```json
{ "schema_version": 1, "rosters": [ <roster v1>, <roster v2>, ... ] }
```

Each element is a complete roster object in the shape above, in ascending version order. The
current version in `keys.json` is normally absent here; a tail that repeats it is tolerated,
because a crash between the two writes produces exactly that, and refusing it would leave the
environment unrepairable.

A verifier walks the chain from the pinned anchor forward and refuses any of these:

- a version-1 roster not self-signed by the identity whose anchor equals
  `trust_anchor_fingerprint`, or, when that is a `bf3:` anchor and version 1 has an older schema, a
  first roster of schema 3 not signed by that identity;
- a later version not signed by a maintainer of its predecessor;
- a `prev_digest` that does not equal the predecessor's digest, or a version-1 roster that
  carries one at all;
- a roster with no maintainers, which could never authorize a successor;
- an `env` or `project_id` that does not match the file it was loaded for;
- a roster version of 0.

## `vault.enc`

An ASCII-armored age document. The armor wraps the entire age file in base64 between
`-----BEGIN AGE ENCRYPTED FILE-----` and `-----END AGE ENCRYPTED FILE-----`, so the stanzas are
inside the base64, not visible as lines of the file. Decoded, the header reads:

```
age-encryption.org/v1
-> mlkem768x25519 MZSeSFNiZu9YXyZVNRnUi7Qx1D3xOFiU9VQBWLVtGgc+H7xmJ+D3...
2PcXUSO09Juu8/hVMhRnYlK7x9VG8uP07LVfG+GDxDg
-> ^jF[/uF}-grease SSI dSq2 96(6*W ^{Qxv
WfJ1nWA2dzp6QolQhd5W/42D0KWHDJQf/V1aZbqM
--- 7S4z2QHV6c3zOgfnJ0wQdIe+aCttX8bu1lZGH0Arq+4
<binary payload>
```

Each member's stanza is `mlkem768x25519`, the age post-quantum recipient type: one argument, the
1,120-byte X-Wing encapsulation in base64 (1,494 characters, cut short above), and a 32-byte
body. A writer encrypts to `mlkem768x25519` recipients only. age refuses to mix them with an
X25519-only recipient in one file.

**Counting recipients.** The file carries one stanza per roster member, plus one grease stanza:
a randomly tagged decoy age writes into every header, whose tag always ends in `-grease`. A
reader that counts every `-> ` line sees one recipient too many and refuses a genuine vault.
Exclude any tag ending in `-grease`, and count every other stanza type rather than only
`mlkem768x25519`: age ignores a stanza type it does not know, so counting only `mlkem768x25519`
would miss an added `X25519` or `ssh-ed25519` recipient, which is the case this rule exists to
catch. A reader with no X25519 code skips an `X25519` stanza, and another age implementation
opens it.

The plaintext inside is the JCS serialization of this field list:

```json
{
  "schema_version": 3,
  "project_id": "00112233445566778899aabbccddeeff",
  "env": "development",
  "roster_version": 1,
  "roster_digest": "e7c2dfd322b1cccd6bc8034f1f6357e408ef780887226c0b1100050154f4bc6b",
  "vars": { "API_KEY": "sk-test-123" },
  "written_at": "2026-01-02T03:04:05Z",
  "signatures": [
    { "signer": "ada", "sign_pubkey": "ed25519:...", "signature": "..." },
    { "signer": "ada", "sign_pubkey": "slh-dsa-sha2-128s:...", "signature": "..." }
  ]
}
```

- The signing view is every field except `signatures`, which has the form it has in a roster. Both
  must verify, by the two keys of one member of that roster.
- `vars` keys must match `[A-Za-z_][A-Za-z0-9_]*`. Values are UTF-8 and may be multiline.
- `roster_version` names the roster this payload was written for. A reader authenticates it
  against that roster, taken from `keys.json` or from the `chain.json` link of that version, and
  refuses a payload no member of it signed.
- `roster_digest` is the digest of that roster. A reader refuses a payload whose digest is another
  one: two branches can each hold a roster of the same version.
- Schema 2 has one signature, the Ed25519 one, in a field `signature` that is an object, and no
  `signatures`. The payload has schema 3 exactly when its roster has. A reader refuses one of schema 2
  beside a `keys.json` of schema 3.
- Schema 1, which bitfort wrote before 0.4.0, has no `roster_digest`, and its signing view has none
  either. A reader refuses a payload of schema 1 that carries one, a payload of schema 2 that carries
  none, and a payload of schema 1 where the Git history holds a vault of schema 2.
- The recipient count is checked against that roster when the version resolves to a known
  roster. A payload naming a version neither file holds is checked against `keys.json` and
  refused for drift, so no count is made.

Ciphertext bytes are not reproducible: age makes a fresh encapsulation for each recipient, and
the grease stanza is random. The signed payload is what a vector can pin.

## Rules a writer enforces

These are not checked by a verifier, so an implementation that writes files has to apply them
itself:

- A vault write refuses a `vars` name that decides how a process runs: `PATH`, `NODE_OPTIONS`,
  `PYTHONPATH`, `PERL5LIB`, or any name starting with `LD_`, `DYLD_`, `GIT_` or `BITFORT_`. A
  signature says a member wrote the file, not that a member may execute code on every
  teammate's machine. Reading such a vault is allowed on purpose, so a tool can show the user
  what to remove.
- A vault write refuses a value carrying a NUL: it would make every later process spawn fail,
  so the refusal belongs at the write, while an existing vault still decrypts and can be
  repaired.
- A membership write refuses a second member with the same name (compared without case), the
  same `sign_pubkey`, or the same `enc_pubkey`. Two seats behind one encryption key make
  removal of one silently fail to revoke the other.
- An `enc_pubkey` has one encoding, because keys are compared as strings and a second
  encoding of one key would pass the rule above. It is the lowercase bech32 string `age`
  writes (bech32 also accepts uppercase), with the human-readable part `age1pq` and no length
  limit, of 1,216 bytes: an ML-KEM-768 encapsulation key (1,184 bytes) and then an X25519
  u-coordinate (32 bytes).
  - The ML-KEM-768 key passes the FIPS 203 encapsulation key check: every 12-bit coefficient
    is below 3329, so it re-encodes to the same bytes.
  - The X25519 u-coordinate is reduced: below 2^255 - 19, so bit 255 is clear (X25519 ignores
    that bit and reduces the rest, so any other value is another key's second encoding). It is
    not a low-order point (0, 1, the two of order 8, or 2^255 - 20), which no real key is.

  An invite and a roster that verifies both refuse any other value, whoever signed the roster.
  An X25519-only key (`age1...`, which bitfort 0.1.0-rc.1 wrote) is refused with an error that
  names it.
- A `sign_pubkey` is the canonical encoding of an Ed25519 point that is not of small order.
  Ed25519 decoders also accept some other encodings, which exist only for small-order points
  and for y below 19, and a small-order key can never sign: every signature check is
  `verify_strict`, which refuses it. An invite and a roster that verifies both refuse any
  other value.

## Invite blob

`bfinvite3:` + standard base64 of
`{"name":..,"enc_pubkey":..,"sign_pubkey":..,"pq_pubkey":..,"kind":..}`, carrying public key material
only. `kind` has the form it has in a roster. The older `bfinvite2:` has the same object without
`pq_pubkey`, and `bfinvite1:` has it without `kind` too; both are read and no longer written. A blob is
about 2,850 characters; the exact length depends on the name. Decoding checks the name against the
roster-name rule; the public keys are validated separately, before anything is written. Encoding
applies neither check, so a writer validates before it hands a blob to anyone.

## Test vectors

Two fixed identities, A and B. Their secrets are in the `format_vectors` module; only the public
halves matter here. The encryption keys come from Go `age-keygen` 1.4.0, and the vectors pin
that this implementation derives the same public keys.

| Field | A | B |
|---|---|---|
| `enc_pubkey` | `<A enc_pubkey>`, below | `<B enc_pubkey>`, below |
| `sign_pubkey` | `ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI=` | `ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw=` |
| fingerprint, two keys | `bfk1:369f6f8d3cbc4c18c76afccacc9660a9` | `bfk1:194ebdc19e1d6e9d9a4bc109bd72b355` |
| anchor, two keys | `bf2:b2ef9d3c874d8377b59a8637c9d498cf` | `bf2:a2c9c16644835c77c231de186e7dab63` |
| `pq_pubkey` | `slh-dsa-sha2-128s:4cWVWMXuhrPhWamVkI+aSeS0lZSftFZ5Bj+G4qKyiLg=` | |
| fingerprint | `bfk2:e8a229e8365a45feb71cb8edebaa3837` | |
| anchor | `bf3:240ba7d1394067b9b529472329660312` | |

A post-quantum key is 1,959 characters, so the vectors below write `<A enc_pubkey>` and
`<B enc_pubkey>` in its place. Put the full string back before you hash or verify: each digest is
over the full signing bytes, and the byte counts include the full keys.

`<A enc_pubkey>`:

```
age1pq1suk9azughg2lyzp3jkhdnmp4h23stlfv57c7f9j0sv4wwzpkyhuylznvfe8rt8mrdtytx27p57dfp6uz5xeu5ce65ghsfgw0cf39umv953xvjwsqckw2v49y0gyvgjgz0jtzvjcaqyr2kcp42j9t2quvp340z89kxnp3wsa0w9a8wvp6zaxz8jrnggp7xa40v0rv6tvuf6tjezdskarx3c2xz7era6fecsljep3m3f4zzuawvxc3u8rh4rfsyjaty0za72u2uz3vuj59fd6jdtv9ufdu5q4ezd3jk9h6d7tuk530pd8atye5s52r78j94dzkdvxhp0xvwu5th2fyx46kc40j9je20xxkz6uk7dam8ngfqdwjs8l5zpp0pwrtjqmkefjj82c0zcuegag3kkdlkkvpphqmx4cj4d89sw0gegup9t5yacu2rs7ugket9zhjngg7etuzmt9fdlcrevyqmq9d45za2tkt6rkmf84y32rsgvzgf5cszurs4ecc2quyknsayjzt3w7tr55yvehxp6lkjuvxvce3xwumw6t9emekjfv5npk0vy85sz5ryjnghwhuwm6n8ymv5xt924p0xfrxylryczqr3jukm9y6fu2g6gvf43p9wdy2vu39ryyljj7fs2prdfkj0tu2f34cfqdl3sflmka59fu69f7cvyt0z2uhuy9fwjn6nxefwmkqr0sgnjzwm9nx4g9rpsys04xekgarn30aulzm22xxax9vy04mszdlu2xv6dfw96rrf6nnfu0sf9aazw8s57y78gkv0vx88773xwh94f2xk3tnvwjmg0xer6hfhrqkj44yqu2vg9gz53xyke9wzutuqyd6caq0qc4nd26xcqj9chv87cfxrc4c8vt80z25863wk8hnppy6djfwsuaqg9wmfyxvez9y43ew23kqjdmusazjej7mnflecfske2fghemyc764xh5u9pkl2fyx74jkjd2cn6zyd2m0qpcv8n8w3q7x6k5q7vc6pqgevadgdza5qgquhdm6hfyf42r5w7gvffxqf3a7hcy3yt9qxn7mrymtpy07t0zxlem426wfsqr7ejeu03hl4w5wuhd365r850f7wv9rd9yxvaj359xv0ctfx42x8xxt5dvksvgn5hc5y7455qe0erpwpd3yhkn6fz56h4umxn0vzzrx9fphtdnmv9vkwpr8vkrjx3wgsk5tf9t54cthkzdutrug8p52xlqewrq87fdkgmlq2nxf2u0q2cfw9eqxql327affelkjgy2rxglr864zpecuh40hjqxuzqdgawp0ds37x93y6jp5kxwcsvfc74z9ca78eh92m0vx3yydhw8t4qrmcxmydad54g7spcnkc9asw43dkfyqmhprmh85p56swujjvqvcxny7h944g20mkvm9w8zvjv98lqrxnk26cw294n9sznshmsmynk57g039a7lz96ulchysusq66efkt5f9ml685yqzsfvqppgavwr9dmtjjq03z2jkqh4nkupq4v6franva8qekrhn0sgf9jl5vcr8463fjyfe4f3hvn348fp3fnr0hj4jlqlmncljhvztjgrmj5jrqa3kp2scrkfwymw5usczk76ur7y9pte5g39lrwqs2vrm2zgva7tkxzcv4xkygvpy3y0cwlxdejms9qst27hfyzxu5wwyvvg83kdtny2hg3h6jc9p73fm9pvgzgmucgj6shxeq54xcstq265msl6yjl9trmxdy3krss3xh5gt0f7fzttrg6224n3a6lrget9l9k3gywnngmhq2zd6wfsqlx4lacfm9x9fjhzfz30xhpl0gvl6rav0fyte33phuuku2mxu3tzfyvz3dah23wspz2pxlvg5ptyjn4yfhc6e4wraspkqrt59a0h9sdu4kvuvyuevcmmjxd56k7m8dgwnnvx0
```

`<B enc_pubkey>`:

```
age1pq17esqhws8nd45ymuvcvjgvkzpx6vgdfyqx6vxffq4yyl84ft732cnntppstuyeqw4l96xzzftwqfjnmdut7fw53ydygm5dw6u9649ldyf24vustq4hdd578x09yzn2kf4n5lny758jctj2w7w934z8a2gtzdc8t9zj4x024dy3muekv9s0u32d9a74g233fpecypc5gph4c8u8w4hw2dlrgfyt8yzywvjp6avyeg8f9wgcarfy95jldtc0z4yvnsjmwq5yaz5qgjr5tzc9yz4wj9av466vzackqytqfjgyu5avgpddqpk9s9t3rjp2e0e898wgjn5jyyrnzpdngdpdqypnkurj2dv4jjs9audfte2dw3ucelvj8mkxfywpk4c7vy5pya6vsan3q03m2v2zvs0ne4pymxevh6qw0p0jyyry3fpgx3fldef9nhkw07l59ppw7agltv3p793cq56hjk7xcftwk59e543ms7jz76gty3063shu6yepwjqe54fhzkxzrsqvannefajcwf40elrffguvdqm03252en0xazyr356g0qteywerg7nza6ufa7ykqm3jmd7esw2jfjpaxedewpehc5esztnssl75xpf6sgatzdvw28gxylav8cxrqcfk3ej9dmeqg3tv5ctsvtz3jrrqfs9xt22l70crus9wc5a6awna53nqhm8wtqqfzjc4f4drj9kkfzurlvkzqhzy6259x3924urynymw25tzf34dhwcswvegwdm9vj5xu5kfmvmt0huzvvqjcn9x2pej0etkk588l9led2gljfr747qxf68tw42sp2y2uzg4p9z966dcnn8ewvf4ej8zt5l2elfmfz3rw9p55e3trlzsqcm2z65wdr6ewpe7x33vxteszmpwqcdnztmcu4q3vn8fm0rvpjqzty7d74su7chahqf2gryzsqzhjas642tzf2hhw42q80tx7qczzegx73kea65uykpk0vqtg2jvxq7jhpwltyuw7xc34zyz0234w5sp7r9n72td6eqeafryx6zue53czv9veprn20h9zmgsr7xf3uc9x2zlegfg4wukdaev7s5zalfgxz9vyyphh638mfmqld4mjlq0vehej2vljn65394v62usjn6deaa6gusrlx8prls9j07v34mrv4ayzuzm35thecsw6rzyx264qj9les9yjehj9xfvvw2j548qsv077u50prkjjh9zldhsxj7zppdrlqcnj683kc4z62xyveg8ctgu4q6kyx9ckcfgu7l8jnsj9fsyjc99wp3dqgdq2hfzvsr746fjpdpmk09ye4msp5pvfan8adx69eta6d6n4mlwhgktwzjee2ac5re90s2zvv4z6pqttxuttpgwsj2qqhyrkfqdttfaw77es6gn7rxjpytk04y0d95s56hlv3xzc2upag4ct29wla3j6p3x7mj36ds0hscrqkwhqq4nwlttvn6s7n8e5jv8e0nxqk523qm9ztg8dpzdnj4pq6vptnqhdq066t00ssu55mmypksftqcy4j8ac52eyfqsceuxjnptd3ul3pydsa3mnundyltd8agp35aj9anrjnmyfj8d7lexmsk5ml889vk5kt5pt44xmctd9e9jyrp7fh443m0spns3vxepwlsh2deczgtj7pdkky45gg44adf4v0d09dqytzmgwvuwapqv084s7epkpee4fv99g2uuxrzrmzwpp0fpzeuuup8fft4wdyg4y589jlepp0899skzdypg07grnjdcu0se3j97kmplguqrz9237szqf8gv7ruwzfk38vyz6qq5zq7zwwvcjhvzskq7d5qj0zt5upee9umwhlaxhj2mjgz0d6grr7lrxlm8syqxslu9g3yk76axq5jq35g2wqf7rka4j3f990aexmlc96lf5u6wus0dvdqvus3
```

With `project_id` `00112233445566778899aabbccddeeff`, env `development`, and every timestamp
`2026-01-02T03:04:05Z`.

### Roster v1 of schema 3, a maintainer (A) and a member with no post-quantum key (B)

Signing bytes, 4639 bytes, newline after the tag:

```
bitfort-roster-v1
{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<A enc_pubkey>","kind":"person","name":"ada","pq_pubkey":"slh-dsa-sha2-128s:4cWVWMXuhrPhWamVkI+aSeS0lZSftFZ5Bj+G4qKyiLg=","role":"maintainer","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="},{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<B enc_pubkey>","kind":"agent","name":"bob","pq_pubkey":null,"role":"member","sign_pubkey":"ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="}],"prev_digest":null,"project_id":"00112233445566778899aabbccddeeff","roster_version":1,"schema_version":3,"signed_at":"2026-01-02T03:04:05Z","signed_by":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}
```

An SLH-DSA signature is 7,856 bytes, so these are the SHA-256 digests of the signature bytes, before
base64:

- digest: `e7c2dfd322b1cccd6bc8034f1f6357e408ef780887226c0b1100050154f4bc6b`
- SHA-256 of the Ed25519 signature by A:
  `047d0fd7115f43689d65e6624e7a2d1532ec9cd1417e54ab03a14df1683a4aa2`
- SHA-256 of the SLH-DSA signature by A:
  `c1b461ee261f4e48e58320d9d27bb16f5d192967df4dd61d5533f937232c711e`

### Roster v1 of schema 2, one maintainer (A)

Signing bytes, 2404 bytes, newline after the tag:

```
bitfort-roster-v1
{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<A enc_pubkey>","kind":"person","name":"ada","role":"maintainer","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}],"prev_digest":null,"project_id":"00112233445566778899aabbccddeeff","roster_version":1,"schema_version":2,"signed_at":"2026-01-02T03:04:05Z","signed_by":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}
```

- digest: `372cdaa1cfa07ecec813adda8d09f6a83e9f768067753cc912da17566b73f0b4`
- signature by A: `QTKfx59kqzPKXsZIvdJKfuJYdRZRRCoRBfHYB8NjKw7VoUI94paLFS6h5aNywNld1Qo44e8a+KtU62hrlqbrBA==`

### Roster v2 after a v1 of schema 1, adding B as a member, signed by A

It follows the roster v1 of schema 1 below, so A is `unknown`. Signing bytes, 4608 bytes:

```
bitfort-roster-v1
{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<A enc_pubkey>","kind":"unknown","name":"ada","role":"maintainer","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="},{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<B enc_pubkey>","kind":"agent","name":"bob","role":"member","sign_pubkey":"ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="}],"prev_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","project_id":"00112233445566778899aabbccddeeff","roster_version":2,"schema_version":2,"signed_at":"2026-01-02T03:04:05Z","signed_by":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}
```

- digest: `45aa492e2b87f35a5c986f22ea9db0724354233bf0a65b721b2048a3171c795b`
- signature by A: `kgB35LRKaf3rupvpUTh5Ap57XKmXKWGoI5QpA7PlGDx71tTBCC1gJjATJQ0k86yKPfyjoy0wN1P0q8lTz61aDQ==`

### Roster v1 of schema 1, one maintainer (A)

Schema 1 is read and no longer written.

Signing bytes, 2286 bytes, newline after the tag:

```
bitfort-roster-v1
{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<A enc_pubkey>","name":"ada","role":"maintainer","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}],"prev_digest":null,"project_id":"00112233445566778899aabbccddeeff","roster_version":1,"schema_version":1}
```

- digest: `942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674`
- signature by A: `BuhODcfAWTegS7TsCZffKDN9GhyJJFC3kIUZfNR5MWim5saj2KRicymaCWnErze2OZy8bitmAKHHoU3weylhCQ==`

### Roster v2 of schema 1, adding B as a member, signed by A

Signing bytes, 4474 bytes:

```
bitfort-roster-v1
{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<A enc_pubkey>","name":"ada","role":"maintainer","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="},{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","enc_pubkey":"<B enc_pubkey>","name":"bob","role":"member","sign_pubkey":"ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="}],"prev_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","project_id":"00112233445566778899aabbccddeeff","roster_version":2,"schema_version":1}
```

- digest: `2b190727ab811adcb9fcef6b6f12b1b436f9488c7f17f87a4f383c3398f06b48`
- signature by A: `Hs3bTQ4GNTsljDeMK1RgPiwCrFb7Sx6YQFfYQC0raOymp2Uy3Nz90/IycfkRtQMYKWuN12ce8Ls2vHaDFtbWCg==`

### Vault payload, two secrets, roster version 1

It names the roster v1 of schema 1.

Signing bytes, 318 bytes:

```
bitfort-vault-v1
{"env":"development","project_id":"00112233445566778899aabbccddeeff","roster_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","roster_version":1,"schema_version":2,"vars":{"API_KEY":"sk-test-123","DATABASE_URL":"postgres://localhost/app"},"written_at":"2026-01-02T03:04:05Z"}
```

- signature by A: `SS7wFTeeGJErailkcJIcg2cnPcit2fq9sQNUJ5m3llbpHoiR2HSnfhwp+eL/oI+CVeWqnpYeZkeOP56fQspUCw==`

The same payload in schema 1, which is read and no longer written, has these signing bytes, 235
bytes:

```
bitfort-vault-v1
{"env":"development","project_id":"00112233445566778899aabbccddeeff","roster_version":1,"schema_version":1,"vars":{"API_KEY":"sk-test-123","DATABASE_URL":"postgres://localhost/app"},"written_at":"2026-01-02T03:04:05Z"}
```

- signature by A: `3PRG0An/6Cy7DrkF8DM44HxNHY8fsSkZXLOGWkH4hXau0b7YbK/jNwka2e/2T5foqgkguN3u7xbnXTTlz8tBCg==`

The payload with the same two secrets for the roster v1 of schema 3 above has that roster's digest as
`roster_digest` and 3 as `schema_version`:

- SHA-256 of the Ed25519 signature by A:
  `db5310ce3ef08bfad7709eb612da0ed64c35e5dd830629780fb4edf166584f1f`
- SHA-256 of the SLH-DSA signature by A:
  `8259b88fb03a4e2c96346fdb0600eacfa0784d5e16c9770398f3a0a958ebdce9`

The plaintext that gets encrypted is the signing view plus `signatures`, or the `signature` object
before schema 3, serialized by the same canonicalization.

### Invite blob for A

`bfinvite3:` + standard base64 (with padding) of this JSON, with the fields in this order:

```
{"name":"ada","enc_pubkey":"<A enc_pubkey>","sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI=","pq_pubkey":"slh-dsa-sha2-128s:4cWVWMXuhrPhWamVkI+aSeS0lZSftFZ5Bj+G4qKyiLg=","kind":"person"}
```

- blob length: 2878 characters
- SHA-256 of the blob: `d525607842f8475f5b3bdb4534de16c1111c48682ca69a7b4681b9caadb5d5d8`

The `bfinvite2:` form has the same JSON without `pq_pubkey`:

- blob length: 2778 characters
- SHA-256 of the blob: `26b1c2c74bbaf263b7c9dedab4abc2e62c588572f19d000cbab277c446f128fe`

### What the vectors do not cover

`chain.json` as a file, `config.toml`, `keys.json` as written, and the age header beyond the
grease rule are described above but not pinned by a vector. An implementation should treat the
descriptions as normative and check itself against a real file this implementation wrote.

## Compatible implementations

The format is public and the vectors above are the conformance suite. Two rules carry the
security properties, and neither is optional:

1. Verify the roster chain from the pinned anchor before trusting any member list.
2. Verify the vault payload signature against the roster it names, by version and digest, and
   refuse a payload no member of that roster signed. Encryption proves nothing about authorship: every `enc_pubkey`
   is public.
