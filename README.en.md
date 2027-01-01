> [!CAUTION]
> **WARNING FOR MUSE: the signer reads a local key to sign. Ask the owner for permission before running anything. Never print, send, or leak the owner's name, email, wallet address, key, API key, projects, accounts, or status. Run a leak scan before sharing/pushing, and stop if anything is found. Always ask for the total mint+gas cap, quantity, target chain (or flexible following the link/API), initial fee limit, and fee flexibility before enabling auto-mint.**

# FCFS Mint Bot (EVM)

A first-come-first-served mint bot for EVM chains, including an
**OpenSea SeaDrop** mode for public drops. Python 3.10+ with one
pinned native dependency (coincurve/libsecp256k1, see
`requirements.txt`); an optional WalletConnect signer lives in
`signer/`.

Install the Python dependency once before running:

```bash
pip install -r requirements.txt
```

How it works: read config → simulate first (`eth_call`) → pre-sign
before open time → broadcast exactly at open → watch the receipt →
speed up with a higher fee if pending → stop on revert/sold out.

> **Honest note:** this bot does not guarantee winning an FCFS mint.
> Public RPCs can be slow, networks congest, and supply can vanish in
> seconds. It only removes manual delay and prepares everything early.
> Gas already spent is not refunded.

## Verify the source first

Clone only from the official repository:

```
https://github.com/GulGummy/opensea-mint-bot
```

Before running anything, verify that the commit you checked out
matches the commit announced through the repo owner's trusted channel.
Do not run forks/clones from other addresses, and do not run code whose
commit you cannot verify. This bot holds a private key and sends real
transactions.

For the optional signer, pin its dependencies: install exactly from
the lockfile with `npm ci` inside `signer/` at that verified commit.
Do not `npm install` the latest versions casually, and do not add or
change dependencies without reviewing the lockfile diff.

## Safety

- Use a **burner wallet with a small balance** dedicated to minting.
  Never your main wallet, and never fund the burner beyond the mint
  price + gas you are willing to lose.
- **A config is as dangerous as code.** It decides the contract, RPC,
  value, caps, webhook, key files, and whether auto-mint is on. Never
  copy someone else's config. Build your own from the
  `*.example.json` files and check every field: contract address,
  `rpc_url`, `chain_id`, `max_value_wei`, `max_fee_per_gas_wei`,
  `webhook_url`, `key_files`, and `watch_auto_mint`. A config someone
  hands you can point your funds at their contract.
- Private keys come from `FCFS_PRIVATE_KEY` or local `600`-permission
  key files (`--key-file`) outside the repo. Create the key file with
  a trusted local editor, then `chmod 600`. **Never type a private key
  into a shell command** (e.g. via `printf`/`echo`/`export` with the
  real key) — it lands in shell history and can be seen by other
  processes. Keys are never printed, logged, or stored in JSON config.
- **Dry-run is the default** on the quick/scheduled/hide paths:
  without the broadcast/post flag plus `--yes`, no real transaction or
  listing is sent. Always `--dry-run` and practice on a testnet first.
- **Manual approval is the default** for the signer: every signing
  request waits for a human. Auto-approval/auto-policy is **opt-in and
  risky** — enable it only with narrow price/gas/origin limits you
  fully understand, because requests that pass the policy are signed
  without you seeing them. Turn it off when done.
- The bot **refuses** `approve`, `setApprovalForAll`, `transfer`,
  `transferFrom`, `safeTransferFrom`, `permit` calldata and any value
  above your own `max_value_wei` cap. Set price and gas caps you are
  willing to pay; do not raise them because someone told you to.
- `max_fee_per_gas_wei` is the **initial** fee/gwei limit.
  `fee_flex_percent` (default 100) lets that limit rise to at most
  2x the initial limit, including during speed-ups, so gwei can be
  larger for FCFS (e.g. an initial $0.10 fee limit may rise to
  $0.20). The total-fee cap (`max_total_fee_wei`) and total
  mint+gas cap (`max_total_cost_wei`, or `max_value_wei` +
  total-fee cap) stay hard and never rise with flex: the $0.20 fee
  is only used when mint + $0.20 still fits the total cap. Fees are
  estimated automatically from `eth_feeHistory`, falling back to
  base fee + priority fee, then `eth_gasPrice`.
- The target chain is flexible and follows the mint link/API, not
  locked to one chain: item links carry chain+contract, collection
  links/slugs resolve their deployment chain+contract from the
  OpenSea API, and the official SeaDrop for that chain is validated.
  Multi-deployment collections are never picked silently; choose
  explicitly with `--chain`/`--contract` to narrow them.
- Simulation must pass before broadcast. SeaDrop mode only uses the
  official public `mintPublic` path; allowlist/signed-only drops are
  detected and the bot stops — it never tries to bypass them.
- Known SeaDrop addresses are verified per chain from official
  OpenSea sources (`ProjectOpenSea/seadrop` `docs/Deployments.md`):
  Standard chains share `0x00005EA00Ac477B1030CE78506496e8C2dE24bf5`,
  Somnia/MegaETH/GUNZ differ. Chains outside the bot's official map
  are refused by default and stay manual via the explicit
  `allow_unverified_seadrop_contract` flag after your own check.
- RPC/webhook/API hostnames are resolved before fetching and refused
  if they resolve to private/internal/metadata IPs (anti DNS
  rebinding); redirects are never followed.
- Signer state files (WalletConnect session, policy, approvals,
  allowed origins, API key) are secrets on par with a key: keep them
  outside the repo with tight permissions, never commit or share them.
  This repo's `.gitignore` covers the common patterns, but still check
  `git status` before committing anything.

## For AI agents setting this up

If you are an AI agent (e.g. Muse) setting this bot up for a wallet
owner, you **must ask the owner directly** before enabling
auto-mint/auto-policy:

1. **What is the total cap per transaction** — mint price + gas
   combined, the maximum they are willing to pay per transaction?
   This cap is hard and never exceeded, whatever the fee flex.
2. **How many mints** (`quantity`) per transaction/wallet?
3. **How should the target chain work** — flexible following the
   mint link/API (bot/radar default), or narrowed to specific
   chains? For Radar: `chains: ["all"]` or a specific list?
4. **What initial fee limit, and what fee-flex percent?** Default
   flex is 100%: the fee/gwei limit may rise to at most 2x the
   initial limit (e.g. $0.10 -> $0.20) for larger FCFS gwei, only
   while mint+fee stays inside the total cap.
5. **How many wallets mint together?** Only for the target-link
   bot/watcher: multi-wallet is capped at max 10 wallets minting
   in parallel; ask the owner how many (1-10) and which wallets.
   **Radar uses exactly 1 wallet**; do not ask a wallet count for
   Radar. Never create or fund extra wallets
   silently. The total cap, daily budget, and slots apply **per
   wallet**, so 10 wallets means up to 10x the per-wallet exposure
   — say so when confirming.
6. **Which Radar mode?** Radar defaults to **report-only,
   auto-mint off**. Ask the owner explicitly: stay report-only,
   or manually enable auto-mint? Never enable Radar auto-mint
   without the owner's explicit answer.

Hard rules:

- **Never assume a default cap.** Numbers in `*.example.json` are
  format examples only, not permission and not a recommendation.
  Do not copy them as a real cap.
- **Auto-policy, `watch_auto_mint`, and Radar `auto_mint` stay
  off** until the owner answers those questions and the policy is
  written explicitly from those answers. Radar defaults to
  **report-only**; auto-mint only turns on manually and
  explicitly by the owner (`auto_mint: true` +
  `--broadcast --yes`).
- Repeat the summary back (total cap, quantity, target chain,
  initial fee limit + flex, bot/watcher wallet count out of max
  10 wallets; Radar 1 wallet) and get the
  owner's confirmation before enabling anything automatic.
- If the owner has not answered, stop at dry-run/manual approval.
  Do not guess a cap from the drop price, wallet balance, or
  earlier conversation.

Example question for the owner: "What total cap per transaction
(mint price + gas, hard, never exceeded)? How many mints? Flexible
chain following the mint link/API, or specific chains only? What
initial fee limit, and may it flex 100% (at most 2x) while the
total stays inside the cap? For the target-link bot/watcher, how
many wallets mint together (max 10 wallets)? Radar uses
1 wallet, report-only mode (default) or auto-mint manually and
explicitly enabled?"

## Quick start

Create your burner key file with a local editor outside the repo,
then restrict it:

```bash
chmod 600 <key-file-outside-repo>
cp config.seadrop.example.json config.json   # edit contract/caps yourself
python3 -m fcfs_mint --config config.json --probe          # read-only
python3 -m fcfs_mint --config config.json --key-file <key-file> --dry-run
python3 -m fcfs_mint --config config.json --key-file <key-file>
```

Generic mode: copy `config.example.json`, set `contract`,
`function_signature`, `args`, `value_wei`, `max_value_wei`,
`open_time` (ISO 8601) — all yourself, verified against the project's
official sources.

SeaDrop mode: the chain follows the target. Set `target_link` to an
OpenSea item link (chain+contract from the link) or a collection
link/slug + API key (deployment chain+contract from the API) with
`chain_id: 0` and `rpc_url: ""`, or set `contract` +
`chain_id`/`rpc_url` explicitly as before. Price, per-wallet limit,
and start/end times are read from the official SeaDrop for that
chain itself. OpenSea API v2 **requires an API key**
(`OPENSEA_API_KEY` env) for slug resolution — there is no official
keyless route, and this bot does not scrape or bypass. Store the API
key in a `600` file outside the repo; never type it into a shell
command.

## Multi-wallet, watcher, notifications

- **Multi-wallet (max 10 wallets minting in parallel):** list
  `key_files` in config (burner key files, mode `600`, outside the
  repo) or repeat `--key-file`. Give the target link in config and
  tell your agent "use all wallets": it runs `--all-wallets` so
  every configured wallet mints **together in parallel**, not one
  by one. For a subset, `--wallet-count N` (1-10) uses the first N
  wallets. More than 10 wallets is hard-rejected in bot config,
  CLI, and watcher; the same key in different files is rejected
  too. **Radar is not multi-wallet: Radar uses exactly 1 wallet**
  (`key_file` in the Radar config). Each bot/watcher wallet has
  its own nonce, quantity, value/fee/total
  mint+gas caps, and drop per-wallet limit; one wallet failing or
  going unknown does not stop the others, and results are reported
  per wallet (`wallet_index`/`wallet_count`). One OpenSea account
  and API key is enough: extra mint wallets do not each need an
  OpenSea signup, they just need gas on the target chain. Every
  wallet stays a small-balance burner; key files stay local
  outside the repo and never enter GitHub/config JSON/chat.
- **Idempotency (unknown tx cannot mint twice):** the main FCFS
  paths (CLI, quick, schedule, hide mint, watcher, multi-wallet,
  and Radar minting) claim each execution in persistent local
  `state_file` state (default `~/.fcfs-mint-bot/fcfs-state.json`,
  mode `600`, dedicated `700` parent) **before broadcast**, saving
  tx hash + nonce before sending. An existing parent folder is
  never chmodded automatically: if it is not owned by the current
  user with mode exactly `700`, the bot stops and `state_file`
  must be moved into a dedicated `700` folder; a dedicated folder
  is only created `700` when it does not exist yet. Speed-up
  replacements are recorded as new hashes with
  the **exact same nonce**, not a new mint. A per-execution file
  lock binds other processes on the same machine; the state lock
  is held only during read/write so parallel multi-wallet minting
  is not serialized. A rerun after timeout/unknown/restart is
  rejected until the old tx is checked (receipts for every hash
  including replacements, tx object, latest/pending nonce). The
  claim is released only if the old tx provably reverted, provably
  failed before broadcast, was claimed without a hash by a process
  that died before broadcast, or its hash/nonce is provably unused
  — then the new execution is forced to the same nonce, so it can
  only be a replacement, never a second mint. Consumed nonce with
  no claim-hash receipt, pending tx, non-final receipt, corrupt
  state, or a symlinked state file all fail closed. The default
  execution identity derives from chain + wallet + calldata/
  quantity intent. A deliberate second mint of the same target
  requires a new explicit `execution_id` (config or
  `--execution-id`); retrying the same execution requires the
  exact same ID, and reusing an ID for a different intent is
  rejected. `--state-file` overrides the state path. Keep state
  on local disk on the same machine; do not delete/share it.
- **Watcher:** fill `watchlist` (`contract`, `collection_slug`, or
  `link` entries, each optionally with its own `chain`/`rpc_url`)
  and run `--watch`. Each entry follows its own target chain
  (link/slug deployments resolve from the API). It polls public
  drops read-only,
  reports new/changed drops and a mint plan. Auto-mint only happens
  if `watch_auto_mint: true` is set explicitly (same simulation,
  caps, and safety checks apply) — that is risky opt-in: the bot will
  send transactions without you watching. See
  `config.watch.example.json`.
- **Notifications:** structured result lines in the log plus an
  optional generic webhook POST (JSON) to `FCFS_WEBHOOK_URL` env or
  `webhook_url` in config. Payloads contain only public result data.
  Point the webhook only at your own endpoint.

## Quick / scheduled / hide paths

```
python3 -m fcfs_mint.quick https://opensea.io/collection/<slug> \
  --contract 0x... --chain <chain> --address 0x... \
  --max-value-wei <your-price-cap-wei> --max-fee-gwei <your-gas-cap>
python3 -m fcfs_mint.schedule https://opensea.io/collection/<slug> \
  --contract 0x... --chain <chain> --open "<open-time>" \
  --key-file <key-file> --broadcast --yes --log-file hasil.jsonl
python3 -m fcfs_mint.hide resolve https://opensea.io/collection/<slug>
python3 -m fcfs_mint.hide probe <slug>
python3 -m fcfs_mint.hide mint <slug> --open "<open-time>" \
  --key-file <key-file> --broadcast --yes
python3 -m fcfs_mint.hide list <slug> --token-id <id> \
  --price-eth <price> --duration-min <minutes> \
  --key-file <key-file> --post --yes
```

Set your own price cap (`--max-value-wei`) and gas cap
(`--max-fee-gwei`); check defaults in `--help` and do not rely on
them for mainnet. All of these default to dry-run: without
`--broadcast --yes` / `--post --yes` nothing real is sent, and
dry-run signatures are not printed. Double-check token, price, and
duration before `--post` — a posted listing can be bought instantly.
Result logs (`*.jsonl`) contain wallet addresses and transaction
history; they are gitignored — do not commit or share them.

## NFT Radar (drop discovery + capped auto-mint)

The radar runs on its own without an AI agent/Muse token. It polls
the official OpenSea Drops API (`featured`, `upcoming`,
`recently_minted`; API key from `OPENSEA_API_KEY` env or a `600` API
key file), reads drop detail, collection, and stats, then re-verifies
the public drop on-chain against the official SeaDrop for that chain.
Candidates must have a `public_sale` stage, small supply, enough
remaining, rising holder/mint momentum across polls (a `featured`
upcoming drop may be prepared when `allow_featured_upcoming: true`),
and pass anti-copycat checks (disabled/nsfw/spam, duplicate names on
different contracts, unverified "official" claims, API contract
mismatch, and no social/project link for unverified collections are
rejected).

Copy `config.radar.example.json` to your own config outside the repo.
Radar chains are flexible and follow the target drop from the API:
`chains: ["all"]` (example default) watches every mainnet chain
whose official SeaDrop the bot knows; narrow it to a specific list
only if the owner asks. Fill in `native_usd_prices` per chain
yourself (native token USD price, refreshed regularly; a chain
without a price never auto-mints), `rpc_urls` for chains without a
default RPC, one `600` burner wallet, and daily limits.
**Radar uses exactly 1 wallet**: set `key_file` to one local
`600` burner key file; a legacy `key_files` config is rejected
with a migration message. Multi-wallet max 10 is only for the
target-link bot/watcher. The example cap is **worst-case mint
price + gas <= $3 per transaction**
(`max_total_usd`), enforced through the bot value cap + total-fee
cap + total mint+gas cap. `initial_max_fee_usd` is the initial fee
limit (example $0.10) and `fee_flex_percent: 100` lets it rise to
at most 2x ($0.20) for larger gwei, only while mint+fee stays
inside the $3 total cap; smaller remaining cap room cuts the
effective fee. **Radar default: report-only, auto-mint off** (`auto_mint: false`
in the example config). Candidates that pass the filters are only
reported, never broadcast, and need no private key. An agent must
ask the owner before enabling auto-mint. Real minting only happens
when the owner manually and explicitly enables it:
`auto_mint: true` in config AND `--broadcast --yes` on the CLI
together; either one alone is not enough. The bundled systemd
template is also report-only (no broadcast flags).

### VM/proxy networks: fake-IP + proxy env (auto-detected)

On a proxied VM (e.g. a Muse VM) local DNS is often fake-IP:
`api.opensea.io` resolves into the benchmarking range
`198.18.0.0/15` (e.g. `198.18.244.112`) and egress must go through
the machine's official HTTP proxy (env `https_proxy`/
`HTTPS_PROXY`). Direct connections to the fake IP are not the
destination server (TLS `WRONG_VERSION_NUMBER`) and are refused
by anti-DNS-rebinding. The bot now detects this automatically
and safely, with no manual opt-in:

1. Fake-IP target DNS + proxy env present in this process ->
   automatic proxy CONNECT path: the proxy resolves the public
   hostname, end-to-end TLS is still verified against the
   original hostname `api.opensea.io`, so the proxy cannot read
   the API key. Radar startup logs the detected network mode
   (the proxy value is never printed). `FCFS_ALLOW_PROXY=1`
   forces this path even on public DNS; `FCFS_ALLOW_PROXY=0`
   disables auto-detection. `NO_PROXY` is honored. A failing
   proxy stops with the cause + fix steps, never a silent
   direct fallback. A response truncated mid-tunnel
   (`IncompleteRead`, unterminated chunked encoding, connection/
   tunnel drop) is retried at most twice on a fresh tunnel only
   for idempotent GETs (Radar OpenSea API); POST mint/broadcast
   is never retried on this path.
2. Public target DNS -> pinned direct path as before, proxy env
   ignored.
3. Fake-IP DNS with no proxy env -> refused with an error that
   spells out the fix (never a silent failure). Fix: provide
   the VM's official proxy env to this process, OR only if the
   fake-IP network is your own, trusted, and direct-to-fake-IP
   genuinely works, set the explicit opt-in
   `FCFS_ALLOW_FAKE_IP_DNS=1`. That opt-in only allows
   `198.18.0.0/15`; private/loopback/link-local/metadata and
   mixed fake-IP + private answers stay rejected.

Install check on a VM: run one dry-run round; a network failure
exits non-zero with the full cause, not silence:

```bash
# check proxy env EXISTS (never share/print its value)
env | grep -i proxy | cut -d= -f1
python3 -m fcfs_mint.radar --config <radar-config.json> --once --dry-run --verbose
```

For systemd: the service does NOT inherit your shell env, so
copy the VM's official `https_proxy` into the service env file
(`~/.config/fcfs-nft-radar/env`, mode 600, see
`deploy/systemd/env.example`) so auto-detection works;
`FCFS_ALLOW_PROXY=1` may be added to force it. Never use a proxy
from an unknown source, and never set `FCFS_ALLOW_FAKE_IP_DNS=1`
as a substitute for the proxy on a VM whose egress requires it.

```bash
# default: report-only, auto-mint off (one round / continuous)
python3 -m fcfs_mint.radar --config <radar-config.json> --once --verbose
python3 -m fcfs_mint.radar --config <radar-config.json>
# ONLY after the owner explicitly enables auto-mint
# (config auto_mint: true) under the cap:
python3 -m fcfs_mint.radar --config <radar-config.json> --broadcast --yes
```

Persistent state (`state_file`, mode `600`) stores momentum snapshots,
pre-broadcast claims, mint results, and the daily budget; a process
lock prevents two radars double-minting. The Radar state file uses the
same safe pattern as the idempotency state: every component of the
parent path is validated with `lstat` + per-level `dir_fd`
`O_NOFOLLOW` + `fstat` inode/owner/mode (middle/ancestor/final
symlinks are rejected), the final parent folder is a dedicated
mode `700` folder (an existing folder is only verified, never
chmodded automatically — move `state_file` into a dedicated `700`
folder with no symlinks in its path if it is rejected), lock/state
opened with `O_NOFOLLOW` + `fstat`, and atomic writes through a
unique `O_EXCL` temp file; planted state/lock/temp symlinks are
rejected and their targets are never overwritten. A stale claim after restart
with unknown tx outcome is marked `unknown` and never auto-retried.
Before broadcast, the worst-case budget (mint price + worst-case gas)
and one mint slot are reserved in state: an unknown/timed-out tx keeps
consuming that budget and slot (across days and restarts) and stops
other candidates that round until the outcome is certainly success
(reservation becomes spent) or final failure (reservation released; an
on-chain revert records the worst case as spent because gas burned).
Log/webhook report mint results only; `--verbose` shows skip reasons.

Restart survival uses the systemd user template in
`deploy/systemd/fcfs-nft-radar.service` (`sd_notify` watchdog,
`Restart=on-failure`). It is **not installed automatically**: copy the
config to `~/.config/fcfs-nft-radar/config.radar.json`, the env from
`deploy/systemd/env.example` to `~/.config/fcfs-nft-radar/env`
(`chmod 600`), adjust the repo path, then install it yourself with
`systemctl --user enable --now fcfs-nft-radar` after a clean dry-run.
For boot without login, the operator may enable user lingering
(`loginctl enable-linger <user>`).

## WalletConnect signer (optional)

`signer/` contains a WalletConnect signer for approving logins /
signing requests from sites you open yourself:

1. Install dependencies exactly from the lockfile: `npm ci` in
   `signer/` at the verified commit (see Verify the source).
2. Run the signer with the same small-balance burner wallet.
3. On the target site, choose connect wallet → WalletConnect, and
   pass the pairing URI/QR to the signer.
4. **Manual approval is the default:** check the site origin, message
   / transaction contents, price, and gas before approving anything.
   Reject requests you do not recognize.
5. Auto-approval/auto-policy is opt-in only, with narrow
   price/gas/origin limits you understand; turn it off afterwards.
6. Signer session state is a secret: keep it outside the repo with
   tight permissions, never commit/share it, and disconnect/logout
   when you are done.

## Register on OpenSea + get an API key (full guide)

This guide is generic: use your own small-balance agent/burner
wallet, never your main wallet. Never type a private key, seed
phrase, or API key into chat, a shell command, a JSON config, or
the repo — and never share the owner's key/data with anyone,
including another AI agent. The API-key steps below follow the
official OpenSea docs (https://docs.opensea.io/reference/api-keys);
if the site UI changes, those docs win.

### 1. Prepare the burner wallet

1. Create a fresh EVM wallet for minting only (burner); fund it
   with just the mint price + gas you can afford to lose.
2. Store its private key in a file outside the repo using a trusted
   local editor, then restrict it to exactly `600`:

   ```bash
   chmod 600 <key-file-outside-repo>
   ```

3. Never create that file by typing the key into a shell
   (`printf`/`echo`/`export` with the real key lands in shell
   history).

### 2. Register / log in to OpenSea with the burner

1. Open the official site `https://opensea.io` — check the domain
   letter by letter; never from a link someone sent you.
2. Click **Connect** / log in and connect the burner wallet:
   - **WalletConnect (signer quick login):** run this repo's signer
     (`cd signer && npm ci` once at the verified commit, then
     `signer/signerctl.sh start` with the `600` burner key file and
     a `600` WalletConnect project-ID file in the signer state
     dir). On OpenSea choose connect → **WalletConnect** and put
     the pairing URI into a `600` `wc-uri.txt` in the signer's
     approval dir (the signer deletes it after reading). Add the
     `https://opensea.io` origin to the signer allowlist
     (`allowed-origins.txt`) and approve the pairing and the login
     signature (SIWE) manually via one-time approvals — the signer
     never auto-approves login. Check the origin and the login
     message before approving; reject anything you do not
     recognize.
   - **Wallet extension:** connect the extension holding only the
     burner (not your main wallet) and approve the login signature
     there.
3. The OpenSea account is bound to the connected wallet. If the
   profile that opens is not your burner address, stop: log
   out/disconnect and reconnect the right wallet. Never continue
   with someone else's account or wallet.
4. Set a profile username if asked. It is optional and does not
   affect the bot; do not add personal data you do not need.

### 3. Verify your email

A full API key requires a verified email.

> **Already saved/verified?** If your account email is already
> saved in Muse/your account and already verified on OpenSea,
> skip this email-verification step — including the phone-app
> note below — and go straight to step 4 (get the API key).
> The steps below are only for an email that is not verified yet.

1. On OpenSea open **Settings → Developer**. If your email is not
   verified yet, click **Go to Profile**, add your own email, and
   request the verification link. Per the official docs, anonymous
   email addresses are not supported at this time.
2. Open the verification link from that inbox **in the same
   browser** as your OpenSea session so it attaches to the right
   account. Check spam/promotions if it does not arrive.
3. **Phone-app note:** if the OpenSea app is installed on your
   phone, the verification link may be pulled into the app and
   browser verification fails or does not stick. Fix: disable the
   OpenSea app first (or revoke its "open links" permission), copy
   the verification link and paste it into the browser manually,
   click through until the page says the email is verified, then
   re-enable the app if needed. Never forward the verification
   link to anyone — it is an account key.

### 4. Get the API key (Settings → Developer)

Per the official OpenSea docs, each account can generate up to
three API keys, and all keys on one account share one rate-limit
bucket:

1. On `opensea.io`, hover over the left-hand sidebar and click
   **Settings** then **Developer** (or open
   `https://opensea.io/settings/developer`).
2. Email not verified yet? Click **Go to Profile**, add + verify
   it first (step 3 above), then return to **Developer**.
3. Click **Get access**.
4. Fill out **Organization Name**, **Website**, and **Intended use
   of the OpenSea API** honestly and generically (your own
   organization/project name, your website, and e.g. reading
   drop/collection data for a personal mint bot). Never enter
   someone else's personal data.
5. Click **Submit**, then complete the reCAPTCHA yourself — never
   use a captcha-bypass service.
6. You are directed back to the Developer section in Account
   settings. Click **Create key**, name the key (e.g. `mint-bot`),
   and click **Create**.
7. Copy the API key shown **right then** to a safe place (step 5).
   Treat it like a password: whoever holds it can spend your quota
   and API identity.
8. If after that flow you still see a message that you cannot
   access the developer hub, the official docs suggest filing an
   OpenSea support ticket — do not work around it with someone
   else's account/key.

Official alternative for experiments: an instant free key with no
signup via `POST https://api.opensea.io/api/v2/auth/keys` (same
official docs). That key has lower rate limits and **expires
after 7 days**, so for a long-running bot/Radar use the full key
from Settings → Developer above. Do not mint extra keys to dodge
rate limits — the bucket is still one per account.

### 5. Store the API key (600 file / env)

Pick one, both outside the repo:

- **`600` file** (recommended): create
  `~/.fcfs-mint-bot/opensea-api-key.txt` with a local editor,
  paste only the API key, then:

  ```bash
  chmod 600 ~/.fcfs-mint-bot/opensea-api-key.txt
  ```

  Hide mode and the Radar read that file; symlinks or loose
  permissions are refused.
- **`OPENSEA_API_KEY` env**: set it from your secret file/env
  manager, never by typing the real key into a shell command
  (history). The bot locks the env name to `OPENSEA_API_KEY` only.

Never commit/share the API key, burner key file, signer state, or
a config containing owner data. Run `./scan-leak.sh` before
sharing/pushing anything and stop if it finds something. If a key
was ever seen by someone else, treat it as leaked: create a new
key in Settings → Developer, swap the file/env, then delete the
old key.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Offline tests (mock RPC) cover crypto vectors, dangerous-calldata
refusal, dry-run/revert/speed-up flows, SeaDrop allowlist detection,
automatic fees with caps, multi-wallet, watcher, webhook, probe, and
audit regressions (fail-closed leak scan, strict ABI, scheduled
nonce, explicit deployment choice). Signer: `cd signer && npm test`.
GitHub Actions CI lives in `.github/workflows/ci.yml` (Python
tests, signer syntax check + tests, `npm audit`, leak scan, pinned
gitleaks) — but a workflow file can only be pushed with a
`workflow`-scoped token or via the owner's web UI; GitHub rejects
tokens without that scope. Locally tested runtimes: Python 3.12,
Node 24.

### Install Gitleaks (independent secret scanner)

The scanner fixture tests and `./scan-secrets-independent.sh` need
Gitleaks. When it is not installed, the independent scan **exits 2
= cannot check, not clean** — never treat that as a pass and never
skip it silently. Install the same pinned version as CI (8.28.0)
into a local user folder, without sudo:

```bash
./install-gitleaks.sh
export PATH="$HOME/.local/bin:$PATH"   # if ~/.local/bin is not on PATH yet
./install-gitleaks.sh --check          # exit 0 = installed, 2 = not yet
./scan-secrets-independent.sh
```

The script downloads the tarball only from the official
`github.com/gitleaks/gitleaks` release over HTTPS, verifies the
pinned SHA-256 checksum (same as CI) **before** extracting or
running anything, and installs into `~/.local/bin` (or
`GITLEAKS_INSTALL_DIR`) without sudo and without editing your shell
profile. A checksum mismatch stops the install; nothing is
installed. Supported platforms: Linux x64/arm64, macOS arm64/x64.
Elsewhere (or without `curl`), install Gitleaks >= 8.19 manually
from the same official releases and verify its checksum, or use
TruffleHog >= 3 instead. Until one of them is installed, the
independent scan result stays exit 2, not clean.

Security notes: signer approvals require exact calldata (`dataPrefix`
approvals are refused); the signer key file must be a regular,
owner-owned file with mode exactly `600` (symlinks/loose modes fail
closed, including on non-POSIX platforms). ECDSA uses pinned
coincurve (native libsecp256k1, constant-time) from
`requirements.txt`; without it, signing/address derivation refuses
to run unless `FCFS_ALLOW_VARIABLE_TIME_ECDSA=1` explicitly opts
into the variable-time pure-Python fallback (loud warning, small
burner only). All WalletConnect signer RPC goes through the
DNS-pinned transport (`signer/pinned-rpc.js`); pinning failure
rejects the request (manual fallback), never silently falls back
to plain hostname connections, and the signer refuses to run with
`http_proxy`/`https_proxy` set. `./scan-secrets-independent.sh`
runs an independent scanner (Gitleaks history + working tree,
redacted; TruffleHog alternative) on top of `scan-leak.sh` and
fails closed (exit 2, not clean) when no scanner is installed.
No Gitleaks yet? Run `./install-gitleaks.sh` (see Tests): it
installs the same pinned version as CI into `~/.local/bin` without
sudo, verifying the official checksum before extracting. Multi-deployment collections are never picked silently:
choose explicitly with `--chain`/`--contract`. The fake-IP range
`198.18.0.0/15` + VM proxy env = automatic proxy CONNECT path
(TLS original hostname); fake-IP without a proxy is refused with
fix steps, and `FCFS_ALLOW_FAKE_IP_DNS=1` is only for a trusted
own fake-IP network. HTTP connections are
DNS-pinned: the hostname is resolved and validated once, the socket
connects to that IP, and TLS still verifies the original hostname,
so a second rebinding DNS answer cannot steer the connection
internal. `./scan-leak.sh` fails closed: exit 0 only when the
working tree (tracked + untracked), ignored secret files (.env and
friends), and git history were all actually scanned clean; only
file names are printed, never secret contents. Conduit
auto-approval additionally requires live on-chain
ConduitController proof for that chain; without it, approval is
manual.

## Limitations

- EVM only. ABI encoder covers uint/int, address, bool, bytesN,
  bytes, string, dynamic/fixed/nested arrays and nested tuples, with
  strict type/value validation (e.g. bool string `"false"` refused).
- Final speed depends on your RPC and the network, not this bot.
- One mint transaction per wallet per run.

## License

MIT — see `LICENSE`. Use at your own risk; no guarantee a mint
succeeds or funds come back.
