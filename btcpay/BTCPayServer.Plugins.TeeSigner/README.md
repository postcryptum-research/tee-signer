# BTCPayServer.Plugins.TeeSigner

Untrusted glue between BTCPay Server (≥ 2.4.7, .NET 10) and the tee-signer daemon. The store
wallet is a **cold** xpub in BTCPay; the plugin

- registers a **TEE payout processor** (`TeeSignerPayoutProcessor`): builds payout PSBTs through
  NBXplorer with full previous transactions and origin hints, sends them to `signerd`
  (`POST /v1/sign` = judge + sign in the enclave), broadcasts, records proofs as the stock
  processor does; refuses a hot wallet outright;
- adds **Send through the enclave** (`/plugins/teesigner/{storeId}/send`) and a **settings/status
  page** (`/plugins/teesigner/{storeId}/settings`: signerd URL + token, tier, MRENCLAVE, xpub match
  against the store wallet, mandate hash, window usage, receipts);
- shows notes on the Send page and the wallet setup page.

It never holds a key; a malicious copy of it can only ask the enclave, which answers inside the
owner's mandate. Before building any PSBT, both signing paths check that the signer's xpub is the
store's wallet (C-R3-4) and refuse by name otherwise.

Three checks on the daemon's side of the plugin (the re-audit of 2026-12-06; `SignerdChecks.cs`, tested without
BTCPay Server by `../BTCPayServer.Plugins.TeeSigner.Tests`):

- **Where the daemon is.** A store's admin is a tenant of the server, so the signerd URL they set must be one the
  server's *operator* allows: `http://tee-signer:7390` by default, or the comma-separated origins in the BTCPay
  Server environment variable `TEE_SIGNER_ALLOWED_URLS` (`http(s)://host:port`, nothing more). Checked when the
  setting is saved and again whenever a stored setting is used; a redirect is an answer and is never followed;
  what the daemon answers is cut before it is shown or logged.
- **Whose wallet it holds.** The xpub guard compares the whole key and the master fingerprint, both required on
  both sides — import the store wallet as `[fingerprint/84'/1'/0']xpub`, as the FAQ says. It names a
  misconfiguration; it is not a security boundary (the daemon is untrusted, the enclave signs only its own inputs).
- **Never signed twice, also when the answer is unusable.** If the enclave signed but the returned PSBT does not
  parse, does not finalize or is another transaction, the payouts are held `InProgress` under the id of the
  transaction that was sent, the processor is switched off for them, and the log says so: settle or cancel them
  by hand. Before, they were signed again every tick.

Tests: `docker run --rm -v "$PWD/btcpay:/src" -w /src/BTCPayServer.Plugins.TeeSigner.Tests mcr.microsoft.com/dotnet/sdk:10.0 dotnet test`

Build (no .NET on the host): `btcpay/docker/Dockerfile.plugin-build` — a `dotnet/sdk:10.0`
container clones `btcpayserver` at `v2.4.7` and publishes this project. Install: the published
`BTCPayServer.Plugins.TeeSigner.dll` under the BTCPay `Plugins/BTCPayServer.Plugins.TeeSigner/`
directory, or `BTCPAY_DEBUG_PLUGINS=/path/to/BTCPayServer.Plugins.TeeSigner.dll` for a dev stack.

## Payout processor: failure handling (2026-11-10)

The processor batches the store's pending payouts into one PSBT, asks the enclave once, and
broadcasts. Three rules, each from a live failure:

- **Fee floor.** The fee rate is the node's estimate for the target (the store's fallback when the
  node has none), never below 1 sat/vB. On a quiet signet the estimate equals the node's own minimum
  relay fee and the rounded fee then falls one satoshi short at broadcast. The mandate's `maxFeeRate`
  is the ceiling; the enclave refuses above it.
- **Never signed twice.** When the node refuses the broadcast, the payout stays `InProgress` with the
  txid as its proof and the *same* transaction is handed to BTCPay's delayed broadcaster, which tries it
  once more and then forgets it, whatever the node answered. So the log line carries the raw transaction:
  if the node still does not have it, a person broadcasts those bytes. The enclave has already charged
  the mandate's window for it; handing the payout back to be re-signed would cost another signature per
  minute (three in three minutes on the test stack). The coins of such a transaction are kept out of
  later builds until NBXplorer knows it.
- **Transient failures never disable the processor.** `CreatePSBT` failures (deposits not yet
  confirmed, an empty wallet) and the enclave's self-clearing refusals (`CAP_*_WINDOW`, `FEE_WINDOW`,
  `FEE_RATE`, `FEE_ABS`, `FROZEN`, `NOT_ARMED`, `CHAIN_STALE`, `CHAIN_REORG`, `FRESHNESS_*`,
  `SEQ_BEHIND_SESSION`) are retried every tick, cost no signature and add nothing to the payout's count.
  Two fee refusals do not clear by themselves and are asked every minute all the same: the store's
  fallback rate above the mandate's `maxFeeRate` where the node gives no estimate, and one payout funded
  from so many small coins that its fee is above `maxFeeAbs`; the log line of a fee refusal names the
  settings to look at.
  Ten failures of any other kind (a destination the mandate will never allow, a malformed payout)
  disable the processor for that payout, as BTCPay's own processor does.

## Payouts under a version 2 mandate: return and voucher (REQ-r20, issue #108)

A version 2 mandate has no allowance for addresses off its list. Such an output is signed only as a **return** of a
received coin to the one script that paid it, or with the owner's **voucher**; otherwise the enclave answers
`DEST_UNKNOWN`. The plugin does not know the mandate, so it asks plainly first (a refusal costs nothing) and only on
that answer goes through the batch one payout at a time. Marks are never sent first: a version 1 mandate refuses any
PSBT that carries one.

- **`PayoutMarks.cs`** (pure, tested without BTCPay Server): the three proprietary PSBT fields (prefix `tee-signer`;
  `0x01` a funding transaction on the input, `0x02` the return mark and `0x03` the voucher on the output), the
  one-payer rule the enclave applies, a strict voucher decoder, and the sorting of refusals. The field keys are
  asserted byte for byte here and in `owner/owner-cli` (`the marked PSBT does not carry the key …`), whose PSBTs the
  enclave's own classifier is tested on.
- **`FundingCapture.cs`**: keeps the funding transactions of every payment a tee-signer store receives. A plugin
  reaches the node only through NBXplorer's RPC proxy, which in a stock deployment passes eleven methods — no
  `getblock`, no `getblockfrompeer`. So the transactions are taken when the payment is first seen unconfirmed:
  `gettxout` still answers for the outputs it spends and gives their depth, `getblockheader` and `getblockhash` give
  the block, `getrawtransaction <txid> 0 <blockhash>` the transaction (a funding transaction still in the mempool is
  served without a block). A payment that arrived while BTCPay Server or NBXplorer was down is found by BTCPay's
  polling and announced only by the invoice event, which the plugin also listens to; such a payment, first seen
  already confirmed, has spent those outputs in the chain's view, and
  `gettxout` answers null; the block of a funding transaction is then still found while any OTHER output of it is
  unspent (`gettxoutproof`, whose answer begins with the block header). Stored as a wallet object of type
  `tee-signer-funding`, at most 200 000 bytes of transactions per payment, and removed when the last coin of that
  payment is spent. Not returnable through the plugin, and said so in the log: a payment first seen confirmed whose
  funding transaction has no unspent output left, and a funding block that a pruned node no longer has.
- **`PayoutBuilder.cs`**: for one payout, a voucher the store holds that fits (script, amount, height), else the
  smallest coin on the receive branch that the destination itself paid and that covers the amount. A return spends
  that coin (`IncludeOnlyOutpoints`), plus the wallet's largest other coin when it does not cover the fee.
- **Refusals.** `DEST_UNKNOWN` on an unmarked payout: it waits for a voucher and is not counted — unless it comes
  with a refusal no voucher would lift (`CAP_TX` and the like), and then a payout asked alone is counted. `FEE_RATE`
  and `FEE_ABS` are retried like a full window, with or without a return or a voucher: the fee is the node's estimate
  of the moment (`FEE_ABS` of several payouts in one transaction halves the batch instead). A failed CreatePSBT is
  retried and adds nothing to the payout's error count. A return the
  enclave refuses for a cause that does not clear by itself (`CAP_RETURN_TX` — which is also the answer of a mandate
  with no `return` class —, any `RETURN_*`, a PSBT above the enclave's 262 144 bytes, measured before it is sent) ends
  the same way: the payout waits for a voucher, uncounted. A voucher the enclave will never honour (`VOUCHER_PARSE`,
  `_SCRIPT`, `_AMOUNT`, `_ENCLAVE`, `_SIG`, `_EXPIRED`, `_USED`) is dropped from the store. `CAP_RETURN_WINDOW`,
  `CAP_VOUCHER_WINDOW`, `VOUCHER_LIST_FULL` and `VOUCHER_TOO_FAR` are retried; the two window answers are also what a
  class that is off gives (for a voucher, alone), so their log line says both readings. Any other refusal of a payout
  that carries a voucher is counted like a refusal that cannot clear.
- **Funding records** are removed when the wallet spends the coin, and every 32nd record kept for a wallet that
  wallet's records are gone through once: a record is removed when NBXplorer knows its transaction for this wallet
  and none of its outputs is a coin of the wallet's (a payment that was replaced, a coin spent outside the plugin).
  A transaction NBXplorer does not know for the wallet keeps its record, so a rebuilt NBXplorer or a wiped wallet
  removes nothing. No gate reaches this (it needs 32 records); the whole rule is one pure function
  (`PayoutMarks.StaleFunding`) under a unit test, and the code around it only asks NBXplorer which transactions it knows.
- **Change addresses.** A PSBT is built without reserving its change address (`ReserveChangeAddress = false`): a
  reservation in NBXplorer is for good, and the enclave signs a change index only within `ownIndexGap` of the highest
  one it has signed, so refused builds must take nothing. The address is marked used once the enclave has signed
  (`PayoutBuilder.ReserveChange`), and by NBXplorer itself when it sees the transaction. A wallet whose next unused
  change address already lies beyond the gap (reservations taken by an earlier version of the plugin) needs NBXplorer's
  `addresses/cancelreservation` once for those key paths; the fix does not give them back.
- **Vouchers.** Of the store's vouchers that fit a payout the one with the smallest amount bound is used, then the
  earliest height; one dated more than 2,016 blocks ahead of the signer's best height does not fit until the chain
  is that close. The log names it for the payout it would pay: in the payout's first line, or — when the voucher is
  added after the payout began to wait — once, in a line of its own. A payout is asked plainly before a voucher is looked for, so a voucher is never sent with a payment
  to a listed address (the enclave would not use it up, and the plugin would drop it). The Send page sends a typed
  voucher only after the enclave has answered `DEST_UNKNOWN`, never uses a stored one, and hands a signed transaction
  the node did not take to the delayed broadcaster (one more try), with its id and raw bytes on the page.
- **After the enclave has signed** nothing leaves `Process` as an exception: BTCPay saves the payouts only when
  `Process` returns, so a throw would lose the record of a payout already signed and it would be signed again. A
  later payout's failed lookup, build or signing call ends the one-by-one pass; a broadcast that fails or is refused
  hands the transaction to the delayed broadcaster and ends the pass too, since NBXplorer still shows its coins as
  unspent; those coins are left out of later builds until NBXplorer knows the transaction. A transaction the node
  will never take (an input gone, a fee its policy refuses) is never known, so its coins stay out until BTCPay is
  restarted; while a build fails for lack of coins the log names the held transactions. With `MinConfirmations`
  set to 0 a payer can bring this on: a build that spends the payer's unconfirmed coin dies when the payer replaces
  that payment before the broadcast, and the other coins of the build are then held; with the default of 1 it takes
  a reorg. The signing call does not
  take the processor's stop: a stop waits for the enclave's answer (60 seconds at most). A processor stopped in
  the middle of a pass (its settings saved, switched on again) ends the pass the same way and the payouts signed
  before are saved. What this does not cover: a signing call whose answer is lost on the way back (the enclave has
  signed and charged the window, the plugin does not know it); BTCPay killed between a signature and its save of
  the payouts (the payout is asked again at the next start); and the list of held coins, which is in memory and
  empty after a restart of BTCPay.
- **Many waiting payouts.** After a batch is refused, at most eight payouts a run are sent to the enclave one by one.
  A payout known to wait (the enclave has answered for it under the mandate in force — recognised by its hash, so a
  loosening counts from the block it takes effect at — and this start of the signer, and the store holds no voucher
  for it) is not sent again and takes none of the eight places; a payout sent and not signed goes last in the next
  run. A payout that waits only because no coin of its payer was found is looked up for one again on every run — whatever
  the batch's answer was, except in the run that has just signed a batch — which costs the enclave nothing: a refund asked before the payment's first confirmation is returned once the block is
  there. One whose return the enclave refused is looked up for a voucher only. A payout known to wait is not put into the batch either, and a batch the enclave refuses
  for a reason that cannot clear is halved and asked again, the rest going in the next run: several payouts together
  can be refused for what none is refused for alone (`TOO_MANY_OUTPUTS`, `TOO_MANY_INPUTS`, `FEE_ABS`, a total above
  `CAP_TX`, `CAP_UNLISTED_TX` or `CAP_TRUSTED_TX`), and the plugin does not know the mandate. Such a refusal is
  counted only against a payout that was asked alone (`FEE_ABS` alone is retried, not counted). Halving keeps the first half, so a payout that cannot pass
  alone and stands first is counted once a run, and the payouts behind it are signed after it is counted out, ten
  runs later; cancelling that payout frees them at once. So payouts that wait for the
  owner do not keep a sweep or a refund behind them from being tried.

None of this is trusted: the enclave recomputes every txid, reads the payer from the funding transactions itself and
verifies the voucher. A wrong field costs a refusal by name.
