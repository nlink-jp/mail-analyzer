# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.3] - 2026-12-31

### Fixed

- Release archives no longer contain the absolute paths of the machine that built
  them (`go build -trimpath`), and `make verify-release` refuses an
  archive that does.
- Linux archives record `root:root` as the owner of every file. They named the
  account that built them.
- `golang.org/x/net` is v0.64.0, which fixes GO-2026-7051 (excessive CPU use while
  processing internationalized host names). `govulncheck` reports the call as
  reachable from this tool.
- Built with Go 1.27.5, which `go.mod` now requires. The published binaries
  were built with Go 1.27.4, whose standard library has GO-2026-7037,
  GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052.

## [0.8.2] - 2026-11-24

### Changed

- `make vuln` — and so `make package` — scans every platform in `PLATFORMS`,
  with the environment `build-all` builds each with. It scanned the host's
  build alone, so an advisory in a Linux- or Windows-only package could not
  stop a release.

### Security

- **OpenTelemetry is updated from v1.44.0 to v1.47.0** (`go.opentelemetry.io/otel`,
  `otel/trace`, `otel/metric`; they come in through the Vertex AI SDK).
  `govulncheck` found GO-2026-6974 (CVE-2026-128085, published 2026-11-23:
  attribute value length limits could be bypassed with U+FFFD runes) on the SDK's tracing path, which mail-analyzer reaches whenever it calls
  Gemini.
  The same update fixes GO-2026-6975 (memory allocation amplification in W3C
  baggage parsing in `go.opentelemetry.io/otel`), whose package mail-analyzer imports
  but whose affected code it does not call.
  Two advisories remain that mail-analyzer does not call: GO-2026-6278 in
  `github.com/gorilla/websocket` (imported by the SDK; fixed only in an
  untagged commit) and GO-2026-5932 against `x/crypto/openpgp`
  (unmaintained, no fixed release).

## [0.8.1] - 2026-11-14

### Security

- **`golang.org/x/net` is updated from v0.52.0 to v0.62.0 and
  `golang.org/x/text` from v0.36.0 to v0.43.0** (mailparse v0.3.1 requires the
  same). Two things in the old versions were reached by this tool:
  - The sender check passes the display name of the From field — text the
    sender writes — to `x/net/idna`, which hands it to
    `x/text/unicode/norm`. GO-2026-5026 (a Punycode label that decodes to
    plain ASCII, such as `xn--example-`, is accepted as a domain) and
    GO-2026-5970 (an endless loop on invalid UTF-8) are in those functions.
    Whether a crafted display name could in fact stall an analysis was not
    tested; the update removes the question.
  - The connection to Vertex AI ran on x/net's own HTTP/2, not the standard
    library's. Measured: a request through the same client against a local
    server was handled by `golang.org/x/net/http2`. Three advisories apply to
    an HTTP/2 client there (GO-2026-4918, -6610, -6611); each needs the
    server end of the connection, which is Google's endpoint under TLS. With
    v0.62.0 built by Go 1.27 the same request is handled by the standard
    library, where they are fixed from Go 1.27.2.

  `grpc` moves to v1.83.2 and `x/crypto` to v0.58.0 for advisories in code
  this build does not call. One advisory remains, against a package this
  build does not import (`x/crypto/openpgp`, unmaintained, no fixed
  release). The Vertex AI SDK is unchanged (v1.70.0).

### Changed

- **Building from source needs Go 1.27.4 or later** (`go.mod`; it was 1.26.1),
  so that no build uses a standard library with the HTTP/2 advisories above.
- **`make package` runs the vulnerability check first** (`make vuln`), so a
  release cannot be built past a finding.

## [0.8.0] - 2026-11-08

### Changed

- **`display_name_spoofing` also fires when the display name is the domain of another
  organization** (#1), as in `"shop.example.jp" <random@unrelated.example>`. Such mail passes
  authentication for the attacker's own domain, so nothing flagged it. The whole name must be a
  domain by the Public Suffix List (`Node.js` and `co.jp` are not), after the IDNA mapping, so
  full-width forms, ideographic dots and invisible characters do not hide it. The registrable domains of
  the name and the address are compared (`shop.example.jp` on `mail.example.jp` is one
  organization). The offline judgment changes: this alone now gives `phishing` at confidence 0.25.
  The alert to the LLM no longer says the name contains an email address when it does not.
  `golang.org/x/net` becomes a direct dependency.

## [0.7.1] - 2026-11-07

### Fixed

- **mailparse v0.3.0.** An address field that does not parse as RFC 5322 is
  now read by a lexer and a small grammar: every address in it is kept (a
  missing comma no longer drops one), and none is made up from a comment, a
  quoted display name or words glued together. A crafted .msg whose compressed
  RTF nests `\field` groups no longer panics, and unclosed parentheses in an
  address field no longer take quadratic time. Well-formed mail reads as
  before (18 real messages compared, no difference).

## [0.7.0] - 2026-11-07

The move to mailparse is redone, together with mail-analyzer-local, eml-to-jsonl and msg-to-jsonl,
so the four read mail the same way. v0.5.0 and v0.6.0 moved this tool alone; the changes below are
against v0.4.0, and the differences from v0.6.0 follow them.

### Changed

- **The message is read by [mailparse](https://github.com/nlink-jp/mailparse) v0.2.0** instead of
  the in-tool parsers (`net/mail` and an `.msg` reader on the community package
  `richardlehane/mscfb`, which is no longer a dependency). mail-analyzer and mail-analyzer-local
  share the parser and indicator code, and eml-to-jsonl and msg-to-jsonl read mail the same way.
  - The format is recognized by content (`.eml`, `.msg`, `winmail.dat`), not by the file extension.
  - `from` lists every From mailbox; display names that are not plain atoms are quoted
    (`Mailbox.String()`), so a name that decodes to an address stays a name.
  - A `.msg` gets its `date`, its Authentication-Results and its Bcc recipients (which were missing
    or listed under To); files larger than 64 MiB are refused.
- **Authentication: the top Authentication-Results decides** (the recipient's own server adds it;
  a forged field sits below). Every field is kept in `authentication.raw` and given to the LLM
  inside the untrusted-data tags; `authentication.conflicting` flags a lower field that disagrees.
  It is information only: in 12 real messages, 10 carried several fields and all 10 disagreed
  through honest forwarding.
- **Sender checks run over every From, Return-Path and Reply-To mailbox**: a check fires when any
  combination fires, so a second From or Reply-To cannot hide the first. Domains and display names
  come from the parsed mailboxes, not from re-parsing a display string.
- **Attached (forwarded) messages are searched**: their URLs and attachments are checked and carry
  `layer` (a mailparse `Message.Walk` path). Sender and authentication checks stay on the outer
  message, and the LLM sees the outer body only.
- **URLs in text/* attachments** (a calendar invitation, say) are checked and carry `attachment`.
- An attachment without a name has an empty `filename` (it was `"attachment"`), and a text part
  other than text/plain and text/html (an inline text/calendar, say) is an attachment, no longer a
  body: it appears in `indicators.attachments`, and its URLs carry `attachment`.

### Added

- `warnings` in the result: mailparse's warnings for the message and every attached message,
  always an array. The LLM is given the warning codes (no message text).

### Compared with v0.6.0

- Authentication verdicts come from the top field; v0.6.0 merged every field and kept the most
  severe verdict, so a lower field's failure (common in honest forwarded mail) overrode the top
  field's pass.
- Attached messages are not a separate `nested` list: their URLs and attachments join the outer
  ones, marked with `layer`.
- **The parser warnings key is renamed `parse_warnings` → `warnings`**, and it is always an array
  (`parse_warnings` was omitted when empty). A reader of v0.6.0's output must read the new key.
- `authentication.raw` (every field) replaces `authentication.per_header` (verdicts per field).

## [0.6.0] - 2026-11-07

### Changed

- **mailparse v0.2.0.** The helpers v0.5.0 kept around mailparse v0.1.0 are gone in favour of mailparse's own:
  `Mailbox.String`, `Message.AllWarnings`, `Body.Origin`, `Field.Collapsed` and its 64 MiB default size limit.
- **Display names are quoted by RFC 5322**: a name that is not plain words — one holding `.` or `(` as well as
  `<`, `@`, `,` or a quote — is quoted (`"J. Smith" <j@example.com>`); v0.5.0 quoted only the last group. On 12
  real messages this changed the `from` of 3 and nothing else.
- **An inline text/calendar (or other text/*) part is converted to UTF-8** by its declared charset, a byte order
  mark or a guess, like the bodies; it was read as raw bytes.

### Fixed

- **A UTF-8 byte order mark before an `.eml`'s header no longer hides the first field**: it swallowed the From
  (or whatever came first) as a malformed line, leaving the sender rules nothing to read. It is now reported as
  `leading_bom`.
- From mailparse v0.2.0: a `.msg` with internet headers also reads its recipient table — Bcc comes from it
  (`bcc_from_mapi`) and a disagreement is reported (`mapi_header_mismatch`); the lenient address reading no
  longer takes a `<` or `@` inside a quoted name or a comment for an address; a byte order mark decides a text's
  charset, so UTF-16 HTML in a `.msg` is no longer garbled.

## [0.5.0] - 2026-11-07

### Changed

- **Mail is read by [mailparse](https://github.com/nlink-jp/mailparse) v0.1.0** instead of the in-house
  `.eml`/`.msg` parser. The community modules `richardlehane/mscfb` and `msoleps` are gone; mailparse reads
  the Outlook container in-house.
- **Every `Authentication-Results` field is read**, and each of SPF, DKIM and DMARC takes the most severe
  verdict any of them gave. Only the first field was read before (and only its first line in a `.msg`), so a
  forged `pass` on top hid a `fail` below. `authentication` gains `per_header` and `conflicting` when there is
  more than one field. On 12 real messages this changed the verdicts of 3 and raised the offline confidence of
  2 by 0.1 (a weak reason added); no judgment changed.
- **The sender rules read every From mailbox** (every From field, every mailbox in it), every Reply-To mailbox
  and every Return-Path, instead of the first From string.
- **Display form of addresses**: mailboxes are rendered from the parsed address — `Name <address>`, a bare
  address without angle brackets (it was `<address>` when the header wrote it so), quotes of the header gone,
  and a display name holding `<`, `>`, `@`, `,`, `"` or `\` quoted. `to`/`cc`/`bcc` split on real address
  boundaries, not on every comma.
- **`.msg` identity comes from the internet headers** when Outlook kept them (From, To, Cc, Subject, Date), and
  from the MAPI properties otherwise; an Exchange `/O=...` sender is shown as written instead of dropped.
- **Bodies have LF line ends** (the LLM excerpt mixed CRLF and LF before), and in a `.msg` the copy of the
  body taken from the compressed RTF is left out of the LLM excerpt when another body of that type exists; its
  links are still checked.
- **Inputs over 64 MiB are refused**; a part over 25 MiB used to be cut silently (and hashed cut).

### Added

- **`parse_warnings`** in the output: mailparse's warning codes for what it met and handled (a malformed header
  line, a duplicated From, damaged Base64, an unclosed boundary, a `.msg` without internet headers...), those
  of attached messages included. The LLM is given the codes.
- **Attached messages are opened**: message/rfc822, a message attached under another type, an embedded `.msg`
  and winmail.dat (TNEF). Their URLs and attachments are checked like the outer ones and marked `in_message`.
- **The LLM sees every From field** (one `From:` line each) and the per-field Authentication-Results verdicts.
- `make lint` (gofmt + golangci-lint).

### Fixed

- **An encoded display name can no longer inject an address**: RFC 2047 was decoded before addresses were
  split, so `=?UTF-8?B?...?= <attacker@...>` became `Bank <security@bank.example> <attacker@...>` and the
  display-name spoofing rule missed it. Addresses are parsed first; the rule now fires.
- **A header line without a colon no longer fails the whole message.**
- **The part after an unclosed multipart boundary is no longer dropped.**
- **An attachment with damaged Base64 is hashed from the bytes that decode**, not as empty data.
- **HTML that declares Shift_JIS only in `<meta charset>` is no longer garbled.**
- **`.msg`: the date is read** (it was always empty), **Bcc recipients are no longer listed as To**, and
  folded header values are read whole.
- **Outlook compressed-RTF bodies and winmail.dat contents are analysed** — their links and attachments were
  not seen.

## [0.4.0] - 2026-11-04

### Changed

- **An unknown key in `config.toml` is now an error** that names the key,
  where it used to be skipped without a word. A typo such as `locaton`
  no longer leaves a setting that seems to do nothing. Remove or correct
  the key the message names.
- **The config file is read by nlink-jp/toml** (v0.1.1) instead of the
  third-party `BurntSushi/toml`, so the tool carries no TOML code from
  outside the organization.

### Fixed

- **`config.example.toml` puts `lang` where it is read.** It sat under
  `[model]`, so uncommenting it set `model.lang`, which the old decoder
  ignored and strict decoding refuses. It is a top-level key and now comes
  before `[gcp]`.
- **`make verify-release` now fails closed.** Its last block chained unzip, the
  packaged binary's `--version` and `spctl` with `&&` and ended the whole chain
  in `|| true`, so a zip that did not unpack or a binary that did not run exited
  0 and the upload proceeded. Each step is now judged on its own, the packaged
  binary's `--version` must contain the tag being released, and only the
  informational `spctl` line may be ignored. Matches the org template
  (CONVENTIONS.md §Code Signing → Verifying a release).
- **The Linux archives no longer carry macOS file metadata.** macOS `tar` wrote
  each bundled file's extended attributes (`com.apple.provenance`, and a Dropbox
  attribute where the tree is synced) into the `.tar.gz` twice: as AppleDouble
  `._` members, which GNU tar extracts as stray `._<name>` files beside the real
  ones, and as `LIBARCHIVE.xattr.*` / `SCHILY.xattr.*` pax headers, which it
  reports as unknown keywords. `make package` now archives with
  `COPYFILE_DISABLE=1 tar --no-xattrs`; each setting stops one of the two.
  Archives already published still carry them; the files themselves are
  unaffected.

### Internal

- `make verify-release` also judges each Linux archive: no AppleDouble or other
  macOS metadata members — listed with `--options 'tar:!mac-ext'`, because a
  plain macOS listing folds `._` members away — no extended attributes as pax
  headers, and exactly the canonical binary, `README.md` and `LICENSE`, compared
  in the C locale.
- The Linux-archive check in `make verify-release` reads each archive's pax
  headers with Python's `tarfile` instead of grepping the decompressed stream,
  which also matched file text that names the keywords (a bundled CHANGELOG,
  for one).

## [0.3.0] - 2026-08-28

### Changed

- **Default model is now `gemini-3.7-flash`** (was `gemini-2.5-flash`), ahead
  of the Vertex AI Gemini 2.5 retirement. Gemini 2.5 models still work when
  set explicitly via config or `MAIL_ANALYZER_MODEL`.
- **Default location is now `global`** (was `us-central1`): Vertex AI serves
  the Gemini 3 family only from the global endpoint — regional endpoints
  return 404 for them. Gemini 2.5 users should set a regional location
  explicitly.
- Updated google.golang.org/genai SDK.

### Added

- Actionable error hint: requesting a Gemini 3 model from a regional endpoint
  used to fail with a bare `404 NOT_FOUND`; the error now explains that
  Gemini 3 models require `location = "global"`.

## [0.2.0] - 2026-07-12

### Removed

- **darwin/amd64 (Intel) pre-built binary.** macOS releases now ship
  **arm64 only**, per the org-wide policy (darwin is Apple-Silicon only; no
  universal binaries). Intel Mac users can build from source.

### Changed

- **Linux release archives are now `.tar.gz`** (darwin/windows remain `.zip`),
  per `nlink-jp/.github` CONVENTIONS.md §Release Archive Standard. Archives
  still bundle `LICENSE` + `README.md` alongside the canonical binary.
- **darwin code-signature identifier** is now the canonical `mail-analyzer`
  (was `mail-analyzer-darwin-arm64`), set via `codesign -i` so it stays
  stable after the archived binary is renamed to its canonical name.

No change to the binary's behaviour — a packaging / build-config release.

## [0.1.2] - 2026-05-23

### Added

- **`package` Makefile target.** Builds all 5 platforms, signs darwin
  binaries with Developer ID, zips each with LICENSE + README.md
  using versioned naming
  (`mail-analyzer-vX.Y.Z-<os>-<arch>.zip`), and notarizes the
  darwin zips. Replaces the previous manual zip step that produced
  the v0.1.1 release.

### Changed

- **Darwin releases are now Developer ID signed and Apple-notarized.**
  `mail-analyzer-v0.1.2-darwin-{amd64,arm64}.zip` carry full Apple
  Developer ID Application signatures and notarization tickets from
  Apple. End users on macOS no longer need to bypass Gatekeeper
  with right-click → Open or `xattr -d com.apple.quarantine` on
  first launch; local users who place `mail-analyzer` under
  Dropbox-synced (or any other FileProvider-managed) paths are no
  longer killed by macOS's ad-hoc + provenance distrust policy.
  Pipeline: `scripts/codesign-darwin.sh` +
  `scripts/notarize-darwin.sh`, driven by `make package`. Adopts
  the org-wide convention in `nlink-jp/.github` CONVENTIONS.md
  §Code Signing.

No behaviour change to the binary itself — feature-wise this is
identical to v0.1.1.

## [0.1.1] - 2026-04-14

### Added

- TOML config file support (`~/.config/mail-analyzer/config.toml`)
- `--config` flag to override config file path
- `GOOGLE_CLOUD_PROJECT` / `GOOGLE_CLOUD_LOCATION` env var fallback

## [0.1.0] - 2026-04-09

### Added

- EML parser with full charset support (adapted from eml-to-jsonl)
- MSG parser with OLE2/MAPI support (adapted from msg-to-jsonl)
- SHA-256 hashing for email files and individual attachments
- Authentication indicator: SPF/DKIM/DMARC result parsing
- Sender indicator: From/Return-Path mismatch, display name spoofing, Reply-To divergence
- URL indicator: extraction, deduplication, defanging, classification (free hosting, shortener, suspicious TLD, Azure Blob)
- Attachment indicator: dangerous extensions, macro-enabled Office, double extension detection
- Routing indicator: X-Mailer classification, suspicious Received header detection (localhost, local domains, IP-only HELO)
- Gemini LLM analysis via google.golang.org/genai SDK (Vertex AI)
- Prompt injection defense with nonce-tagged XML boundaries (defense at prompt top)
- Structured JSON output with composite judgment (is_suspicious, category, confidence, reasons, tags)
- Offline mode (--offline) for rule-based analysis without LLM
- Exponential backoff with jitter for LLM API retries
- SPF/DMARC failure handling: not flagged alone (reduces false positives from forwarded emails)
- Subdomain-aware sender comparison (bounce.mag.subaru.jp matches mag.subaru.jp)
- Broken RFC 2047 encoded-word repair (spaces in Base64 payload from line folding)
- Schema/namespace URL filtering (Microsoft Office XML schemas excluded from analysis)
