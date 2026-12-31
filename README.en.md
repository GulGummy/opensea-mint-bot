# FCFS Mint Bot (EVM)

A first-come-first-served mint bot for EVM chains, including an
**OpenSea SeaDrop** mode for public drops. Pure Python standard
library — nothing to install (Python 3.9+).

How it works: read config → simulate first (`eth_call`) → pre-sign
before open time → broadcast exactly at open → watch the receipt →
speed up with a higher fee if pending → stop on revert/sold out.

> **Honest note:** this bot does not guarantee winning an FCFS mint.
> Public RPCs can be slow, networks congest, and supply can vanish in
> seconds. It only removes manual delay and prepares everything early.

## Safety

- Use a **burner wallet** with a small balance. Never your main wallet.
- Private keys come from `FCFS_PRIVATE_KEY` or local `600`-permission
  key files (`--key-file`, repeatable, or `key_files` in config).
  Keys are never printed, logged, or stored in the JSON config.
- The bot **refuses** `approve`, `setApprovalForAll`, `transfer`,
  `transferFrom`, `safeTransferFrom`, `permit` calldata and any value
  above your own `max_value_wei` cap.
- `max_fee_per_gas_wei` is a hard fee cap that is never exceeded,
  including during speed-ups. Fees are estimated automatically from
  `eth_feeHistory`, falling back to base fee + priority fee, then
  `eth_gasPrice`.
- Simulation must pass before broadcast. SeaDrop mode only uses the
  official public `mintPublic` path; allowlist/signed-only drops are
  detected and the bot stops — it never tries to bypass them.
- Always `--dry-run` and practice on a testnet first.

## Quick start

```bash
printf '0xYOUR_PRIVATE_KEY' > ~/.fcfs-key && chmod 600 ~/.fcfs-key
cp config.seadrop.example.json config.json   # edit contract/caps
python3 -m fcfs_mint --config config.json --probe          # read-only
python3 -m fcfs_mint --config config.json --key-file ~/.fcfs-key --dry-run
python3 -m fcfs_mint --config config.json --key-file ~/.fcfs-key
```

Generic mode: copy `config.example.json`, set `contract`,
`function_signature`, `args`, `value_wei`, `max_value_wei`,
`open_time` (ISO 8601).

SeaDrop mode: set `contract` to the NFT contract address; price,
per-wallet limit, and start/end times are read from SeaDrop itself.
`collection_slug` also works but OpenSea API v2 **requires an API
key** (`OPENSEA_API_KEY` env) — there is no official keyless route,
and this bot does not scrape or bypass. A free key is available
from OpenSea's official instant-key endpoint / developer portal.
Without a key, paste the NFT
contract address from the collection page into `contract` (or into
`collection_slug`; collection URLs are parsed too).

## Multi-wallet, watcher, notifications

- **Multi-wallet:** list `key_files` in config or repeat
  `--key-file`. Each wallet mints in parallel with its own quantity
  and per-wallet limit; results are reported per wallet.
- **Watcher:** fill `watchlist` (`contract` or `collection_slug`
  entries) and run `--watch`. It polls public drops read-only,
  reports new/changed drops and a mint plan. Auto-mint only happens
  if `watch_auto_mint: true` is set explicitly (same simulation,
  caps, and safety checks apply). See `config.watch.example.json`.
- **Notifications:** structured result lines in the log plus an
  optional generic webhook POST (JSON) to `FCFS_WEBHOOK_URL` env or
  `webhook_url` in config. Payloads contain only public result data.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Offline tests (mock RPC) cover crypto vectors, dangerous-calldata
refusal, dry-run/revert/speed-up flows, SeaDrop allowlist detection,
automatic fees with caps, multi-wallet, watcher, webhook, and probe.

## Limitations

- EVM only. ABI encoder covers common types (no tuples/structs).
- Final speed depends on your RPC and the network, not this bot.
- One mint transaction per wallet per run.
