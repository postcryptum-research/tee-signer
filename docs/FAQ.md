# FAQ

Practical questions about running a BTCPay Server store on a tee-signer wallet. Each answer says
what the code does today and on which tier it holds; the project runs on **signet** only, and an
internal review cycle (an AI auditor answering every round's `REQ` with a `RESP`,
[`audit/`](audit/)), not a professional audit, is all the code has had (see the last section).
Russian version: [`FAQ_ru.md`](FAQ_ru.md). The one-page picture: [`HOW_IT_WORKS.md`](HOW_IT_WORKS.md).

The words used below:

- **enclave** — a protected region of the CPU's memory, walled off from the operating system
  (Intel SGX; AMD has an equivalent), in which a special program runs. Here that program holds
  the seed phrase and the private key derived from it: a transaction goes in, a signed
  transaction — or a refusal — comes out, and the key never leaves. The nearest familiar thing
  is a hardware wallet like a Ledger Nano, except built into the server's CPU and signing
  without a button, by the rules you set;
- **wallet key** — the Bitcoin private key derived from the seed inside the enclave; the one
  that actually signs transactions. It is what replaces the hot-wallet key that sits on the
  BTCPay server today, and it never leaves the enclave;
- **the enclave's stamp** — a second, small key the enclave creates at init to sign its *own
  statements*: the identity card and every receipt. It signs no transactions; it exists so the
  owner's monitor can tell the enclave's word from the host's (`identity_pk` in the code and the
  audit documents);
- **`signerd`** — the untrusted daemon next to BTCPay that loads the enclave, stores its sealed
  state on disk, feeds it block headers and exposes a small HTTP API; it cannot authorise anything;
- **the plugin** — `BTCPayServer.Plugins.TeeSigner`: a payout processor and a "send through the
  enclave" page; untrusted glue;
- **mandate** — what the enclave may sign, enforced inside the enclave
  ([`POLICY.md`](POLICY.md)): trusted destinations, caps per transaction and per window, fee
  bounds, structural rules, a validity height, the timelock for loosening changes;
- **owner key** — signs mandate changes, unfreezes, rotates; on the merchant's separate device,
  never on the box;
- **recovery key** — a cold encrypted keyfile that can cancel a pending change, replace a lost
  owner key, and decrypt the **recovery blob** (the seed, encrypted at init to this key);
- **tiers** — T2: SGX with FLC + DCAP (non-debug, attested) — the product; T1: SGX1 without
  Flexible Launch Control (debug launch, no attestation) — the project's build-and-test tier,
  runs but not for money; T0: software, tests only ([`HOW_IT_WORKS.md`](HOW_IT_WORKS.md)).

---

## 1. "I run BTCPay on one server. Which server do I need, what do I do, and what do I get?"

The product runs on tier **T2**: SGX with Flexible Launch Control and DCAP attestation — Azure
DCsv3 (what the project runs), or Xeon E-2200+/Ice Lake+ bare metal with FLC enabled in the
firmware. Choose one with a TPM 2.0 as well, a physical one or the virtual one of a Trusted Launch VM: a
wallet gets the TPM's chain index only when it is created (the setup below says where). (Cheap SGX1 servers without FLC are the project's **build-and-test tier T1**: the
enclave runs there, but not for money — root reads a debug enclave.)

Three things, kept apart, and nothing passes between them but files:

- **your laptop** holds the owner key and the recovery key and runs `owner-cli`;
- **the server** runs BTCPay, the enclave sidecar and `signerd`;
- **a directory on each side** holds what is carried: `~/tee-owner/exchange/` on the laptop,
  `~/tee-signer-exchange/` on the server (the sidecar sees it as `/exchange`).

Every block below says where it runs. There is no tunnel (the optional monitor, further down, is the one exception): `owner-cli` never talks to the server,
the server never talks to the laptop, and a file moves with `scp` in either direction. Each
side finishes its step and hands over a file; that is where one party's work ends and the
other's begins.

**1. The server: hardware and the sidecar.** The in-kernel SGX driver gives `/dev/sgx_enclave`
and `/dev/sgx_provision`; `aesmd` runs with a DCAP quote provider (on Azure, `az-dcap-client`);
`cpuid` leaf 7 reports FLC. On this hardware the enclave launches **non-debug** and its
identity can be attested — that is what makes the seed unreadable to root. The enclave is built
reproducibly and signed with the project's offline ceremony key on a build box, never on the
server (setup 2 says how to reproduce it yourself); what reaches the server is the sidecar image.

```sh
mkdir -p -m 1777 ~/tee-signer-exchange
docker load -i signerd-t2-image.tar.gz
TEE_FRAGMENT=opt-add-tee-signer-t2.custom TEE_EXTRA_FRAGMENTS=opt-save-storage-xxs btcpay/docker/stack.sh gen
btcpay/docker/stack.sh up
btcpay/docker/stack.sh install-plugin
```

The exchange directory is made world-writable with the sticky bit (`-m 1777`): the sidecar runs as
its own user (uid 999) and writes its answers there; a plain `mkdir` gives a directory only you can
write to, and every `--out /exchange/…` would fail with "permission denied".

**2. The laptop: the keys.** The private keys are born here and never leave; only public keys
travel. Linux needs `libtss2-dev` for the TPM backend, `pcscd` and `libpcsclite-dev` for a
YubiKey; the tool is built with `cd owner/owner-cli && cargo build`.

```sh
mkdir -p ~/tee-owner/exchange
cd owner/owner-cli/target/debug
./owner-cli keygen --role recovery --out /media/USB1/recovery.key
./owner-cli keygen --role owner --backend tpm --handle 0x81000100
./owner-cli pubkey --key tpm:0x81000100 > ~/tee-owner/exchange/owner.pub
./owner-cli pubkey --key /media/USB1/recovery.key > ~/tee-owner/exchange/recovery.pub
```

The recovery key asks a passphrase and goes on two USB drives in two places; the owner key lives
inside the laptop's TPM (a YubiKey is setup 2; an encrypted keyfile on a third drive is the
permitted floor). Write the passphrases down somewhere safe: nothing can recover them. A passphrase is at least 4
characters — pick one you will still know in a year.

**The recovery key's passphrase must be long.** That key is the one file here that is made to leave the machine: it
lives on removable media. Whoever holds such a medium can try passphrases for as long as they like, and scrypt only
makes each try slower: four digits are ten thousand tries, less than half an hour on an ordinary eight-core computer (one try takes about 0.6 s on one core). If the recovery
blob is within the same person's reach (a copy of `wallet.json`), the passphrase is then all that stands between them
and the seed. Use five or more random words, or fifteen or more random characters; the tool's floor of 4 is a floor, not
advice. A passphrase this long gets written down: keep the note apart from the drives (a password manager will do);
beside the drive it protects nothing. The same holds for an owner key kept as a file on a drive.
If the passphrase of a key you already have is short, see [Can I change a keyfile's passphrase?](#can-i-change-a-keyfiles-passphrase).

Carry the two public keys to the server:

```sh
scp ~/tee-owner/exchange/owner.pub ~/tee-owner/exchange/recovery.pub you@your-server:tee-signer-exchange/
```

**Before step 3, on a server that has a TPM:** do [the section on the TPM](#how-do-i-put-a-tpm-in-front-of-the-signer-r9) first and create the wallet bound to it. A wallet gets the TPM's chain index only at birth, never later, and without it the limit of issue #141 applies: every start you approve can leave an earlier approved copy signing beside the new one. There, skip the anchor steps, which are for a wallet that exists already, and follow "From the R14 build on". Its two `init` commands take the place of the `init` commands in steps 3 and 4 here (a second `init` on the server is refused: "already initialised"). Make the quote of step 3 between the two, and go on with `recovery-verify` in step 4.

**On a server that has no TPM** steps 3 and 4 create a wallet without a TPM binding. We recommend a wallet that is
born with the TPM's chain index; a later `anchor` cannot add it. Whoever runs a wallet without a TPM binding does so
at their own risk, and `init` says so when it creates one. On `v0.1.0` and the build of 2026-12-27 this risk includes two gaps, both fixed in the build the project's node runs since 2027-01-01 (`21c11dca…`): root can have such a wallet sign on an older state without your approval ([#166](https://github.com/postcryptum-research/tee-signer/issues/166)), and a restart you approve can cost the whole balance ([#171](https://github.com/postcryptum-research/tee-signer/issues/171)).

**3. The server: `init`.** What happens physically: the two public keys go into the enclave.
Inside it, 256 bits of hardware randomness become a 24-word BIP39 mnemonic and a BIP32 master
key; the account `m/84'/1'/0'` is derived; a second, small key is created — the enclave's
**stamp**, which signs the identity card and the receipts and never a transaction; the mnemonic
is encrypted to the recovery public key (the **recovery blob**); and all of it is sealed to this
enclave and written to the sidecar's state volume. The answer — the account xpub, the master
fingerprint, the stamp's public key, the signed identity card and the recovery blob — is a file.
The seed is in none of it, and nothing on the server can sign without the enclave.

```sh
docker exec tee-btcpay-tee-signer-1 signerd init --state-dir /var/lib/signerd --network signet --owner-pk-file /exchange/owner.pub --recovery-pk-file /exchange/recovery.pub --out /exchange/init-response.json
```

On T2 you also want the enclave's proof of identity. The nonce for it is yours, chosen on the
laptop, so that a quote made for anyone else is refused:

```sh
openssl rand -hex 32 > ~/tee-owner/exchange/nonce.txt
scp ~/tee-owner/exchange/nonce.txt you@your-server:tee-signer-exchange/
```

and on the server:

```sh
docker exec tee-btcpay-tee-signer-1 signerd quote --state-dir /var/lib/signerd --nonce-file /exchange/nonce.txt --out /exchange/quote.json
```

Carry both answers back to the laptop:

```sh
scp you@your-server:tee-signer-exchange/init-response.json ~/tee-owner/exchange/
scp you@your-server:tee-signer-exchange/quote.json ~/tee-owner/exchange/
```

**4. The laptop: verify the answer, write the wallet record, check the recovery blob.** Nothing
is sent anywhere in this step. `init --response` checks the identity card's signature and that
the card names the returned xpub, and — with the quote — runs the attestation verifier
**before** writing anything: the certificate chain to the Intel SGX Root CA compiled into
`owner-cli`, the DEBUG bit clear, MRENCLAVE equal to the release's (printed by the build),
MRSIGNER equal to the ceremony key, the identity card's signature, **your** nonce, and Intel's
TCB status (a platform advisory you have reviewed is accepted by name, with a date and a reason,
and that acceptance is part of the record). A failure at any step refuses and names the step;
no record is written, and you do not fund the wallet.

```sh
cd owner/owner-cli/target/debug
./owner-cli init --response ~/tee-owner/exchange/init-response.json --network signet --owner tpm:0x81000100 --recovery-pk-file ~/tee-owner/exchange/recovery.pub --out ~/tee-owner/wallet.json --expect-mrenclave <the release's MRENCLAVE> --quote ~/tee-owner/exchange/quote.json --nonce-file ~/tee-owner/exchange/nonce.txt --accept-advisory INTEL-SA-00615:2026-11-03:reviewed
./owner-cli recovery-verify --wallet ~/tee-owner/wallet.json --recovery-key /media/USB1/recovery.key
```

`--owner` is a *locator*, never a raw key: `tpm:<handle>`, `piv:<slot>` (a YubiKey slot is
attested to Yubico's root first and refused unless that verifies) or a keyfile path. `init`
prints the tier (`T2-release`), the xpub, the fingerprint and the stamp's public key, and writes
`~/tee-owner/wallet.json` — the identity card plus the recovery blob. Keep it; every later
command reads it. `recovery-verify` decrypts the blob with the recovery key, derives the xpub
from the mnemonic, compares it with the xpub the enclave reported, and prints only whether they
match — never the words. Do it before any money arrives.

**Then copy `wallet.json` to a second place.** The recovery blob is made once, at `init`; the signer does not
store it. After this step it is in `wallet.json` and in the answer file `init-response.json`, which still lies in
the exchange folder on the server and on the laptop — the same two machines, so that is no backup. If the laptop
is lost and the server fails afterwards — or a cloud VM comes back on another physical host — the recovery key
has nothing left to open, and the coins are gone with both recovery drives intact.

- *For the seed, one copy is enough:* the blob never changes. Once the copy exists, delete the answer file in
  both places (`rm ~/tee-owner/exchange/init-response.json`, and `ssh you@your-server rm
  tee-signer-exchange/init-response.json`): for someone who finds a drive with the recovery key, that file is the
  other half.
- *For the check against a rollback, copy again:* a copy made now holds no policy and no counts. Its first status
  read takes both from whatever the signer shows at that moment — a rolled-back state or someone else's mandate
  becomes its starting point without a word. So copy `wallet.json` and the signed mandate file again after the
  install and after every change of the mandate; and after restoring an older copy, compare the mandate in the
  first status with that file before you approve anything (`arm`, `anchor`). The status shows only the mandate's
  hash, `mandate_hash`; `./owner-cli policy-show --json <the signed mandate file> --installed-file <policy.json from the server>` prints
  the hash of your file in its `hash` row (after `file:` when it differs from `policy.json`), and that value must
  equal `mandate_hash` (with the tunnel of the monitor open, one pass of `monitor --once` with that file does the
  same comparison and says `MANDATE_FILE_DIFFERS`). A copy older than your last change
  reports `POLICY DIFFERS` — that is the copy being old, not an attack, but check it the same way.

Where the copy goes is your decision; know two things about it. The file shows a reader the wallet's addresses
and balance, through the xpub, and the hint on where the PIN is kept if you set one. And on the same medium as
the recovery key it is the seed behind that key's passphrase alone — the reason that passphrase must be long
(above). If you later want the two apart, deleting the copy does not do it — a deleted file can often be read
back from a flash drive; what does is a fresh medium for the key, checked with `recovery-verify`, and the old
medium destroyed.

**5. Import the wallet into BTCPay as cold.** In the store's wallet setup, import
`[<fingerprint>/84'/1'/0']<xpub>` (signet; both values are in `wallet.json`) as a watch-only
wallet. The plugin's settings page shows whether the signer's xpub matches the store wallet;
both signing paths refuse by name if it does not. "View seed", PayJoin and the stock payout
processor switch themselves off on a cold wallet — that is gate (a) of the e2e suite, and gate
(b) checks that NBXplorer's database holds no key material.

If coins reached the wallet before the import (or while BTCPay was not yet tracking the xpub),
the store shows a zero balance until you rescan: store → **Wallets** → **BTC** → the `…` menu →
**Rescan**. NBXplorer indexes a wallet from the moment it starts tracking it; the rescan finds what
came earlier. The enclave is not involved and nothing is signed.

**6. The mandate: written and signed on the laptop, handed to the server.** Start from the
example in [`POLICY.md`](POLICY.md) §2: your cold-storage descriptor as a *trusted*
destination with its own caps, `return` caps for refunds to the address that paid (e.g.
`maxPerTx` 1 000 000 sat, `maxPerWindow` 5 000 000 sat), a `voucher` cap for payouts you sign one
by one, `limits.window` of 144 blocks, fee bounds, `validity.notAfterHeight` about a year ahead of
the height you see today, `timelockBlocks` 144. Replace the example's key, address and fingerprint
with your own, and leave `chain` out: `policy-build` below writes it. The signed message names
the enclave and the next nonce, so the laptop needs the server's status file first.

On the server:

```sh
docker exec tee-btcpay-tee-signer-1 signerd status --state-dir /var/lib/signerd --out /exchange/status.json
```

Carry it, sign, carry the message back:

```sh
scp you@your-server:tee-signer-exchange/status.json ~/tee-owner/exchange/
cd owner/owner-cli/target/debug
./owner-cli policy-build --json ~/tee-owner/mandate.json --esplora https://mempool.space/signet/api --write
./owner-cli --status-file ~/tee-owner/exchange/status.json --wallet-record ~/tee-owner/wallet.json --out ~/tee-owner/exchange/policy-install.msg policy-sign --json ~/tee-owner/mandate.json --key tpm:0x81000100
scp ~/tee-owner/exchange/policy-install.msg you@your-server:tee-signer-exchange/
```

`policy-build` reads the signet tip from a public Esplora (for value: your own node, `--node-rpc
URL --node-cookie FILE` — the one connection the laptop opens is to *your* node or a public
explorer, never to the signer's server) and fills `chain.checkpoint`; `policy-sign` shows every field, signs the
canonical bytes with the owner key (nonce 0 = the install) and writes the message. On the
server, the file goes to the enclave and its answer comes back as a file:

```sh
docker exec tee-btcpay-tee-signer-1 signerd submit --state-dir /var/lib/signerd --file /exchange/policy-install.msg --out /exchange/policy-install.result.json
docker exec tee-btcpay-tee-signer-1 signerd status --state-dir /var/lib/signerd --out /exchange/status.json
```

`policy-install.result.json` says `ok` or `REFUSED` with the enclave's reasons; `status.json`
shows `installed: true`. Carry `status.json` back whenever you want the laptop's copy current.

**7. Point BTCPay at the signer.** Plugin settings page: signerd URL `http://tee-signer:7390`
(the sidecar's name in the stack — the only address a store may name unless the server's operator
lists others: the environment variable `TEE_SIGNER_ALLOWED_URLS` of the BTCPay Server container,
comma-separated `http(s)://host:port`; any other URL is not saved, and a redirect is never
followed), the token (in the sidecar's state volume: `docker exec
tee-btcpay-tee-signer-1 cat /var/lib/signerd/token`), minimum confirmations, a fallback fee
rate. Enable the **TEE signer** payout processor for the store's on-chain payouts; use **Send
through the enclave** for manual sends. Create a small pull payment and a payout to an address
the mandate allows: one of your trusted addresses, or an address you signed a voucher for
(`owner-cli voucher`, under "How do I pay an address that is not on my list" below). The processor builds the
PSBT, the enclave signs it, and `seq` in the status — the enclave's count of signatures —
advances by one. A payout to any other address is not signed under a version 2 mandate: the
plugin's log says that it waits for the owner's voucher. The token rate-limits and keeps stray containers out; it is not a
secret in the threat model (an attacker who has it is still bound by the mandate).

**8. After any restart of the signer** — a reboot, an update, a crash — the enclave signs nothing
until you approve that start (R7; for a wallet without a TPM only from the build with the fix of #166 on). The status file says
`boot_armed: false` and carries the
start's challenge; the plugin's settings page shows the same pause, with the challenge. Approve it the same way as any
owner step: status file to the laptop, a signed message back.

On the server:

```sh
docker exec tee-btcpay-tee-signer-1 signerd status --state-dir /var/lib/signerd --out /exchange/status.json
```

On the laptop:

```sh
scp you@your-server:tee-signer-exchange/status.json ~/tee-owner/exchange/
cd owner/owner-cli/target/debug
./owner-cli --status-file ~/tee-owner/exchange/status.json --wallet-record ~/tee-owner/wallet.json --out ~/tee-owner/exchange/arm.msg arm --key tpm:0x81000100
scp ~/tee-owner/exchange/arm.msg you@your-server:tee-signer-exchange/
```

`arm` compares the enclave's sequence with the highest one your laptop has seen (kept in
`wallet.json`) and refuses if the enclave remembers less — the signature of a restored older
state; you can override that only in writing, and it is logged in the record. On the server:

```sh
docker exec tee-btcpay-tee-signer-1 signerd submit --state-dir /var/lib/signerd --file /exchange/arm.msg --out /exchange/arm.result.json
```

Payouts resume. A reboot at night is a pause until your morning, never a loss.

*With a TPM in front of the enclave (R9; the project's node has run this way since 2026-11-17, on its
VM's virtual TPM, and since 2026-12-15 with the chain index of R18 beside the counter):* a physical TPM on your own server, or the virtual TPM of a
Trusted-Launch VM. The enclave checks the TPM's counter against the value it sealed last and arms
itself when they agree, so a restart no longer waits for you; the pause above stays the fallback
whenever the counter disagrees. Against root inside the server the counter cannot be turned back;
against the cloud provider, who owns a virtual TPM, the protection is the same as without one. How to
set it up: ["How do I put a TPM in front of the signer?"](#how-do-i-put-a-tpm-in-front-of-the-signer-r9)
below.

**What you get:** the seed is never a file; a stolen admin login, a bad plugin or a hacked BTCPay
container can at most do what the mandate lists. With the setup's version 2 example that is a
payment to one of your trusted addresses, a return of a received coin to the address that paid
it, and a payment you signed a voucher for, each within its caps. An address of the attacker's
own is paid only if the coin came from it. Under a version 1 mandate with an `unlisted` budget
they can also spend that budget in every window. Root on the server cannot read the
seed, and cannot replay a window's payouts while you are away: that needs a restart, and a
restarted enclave waits for your key (without a TPM this does not hold today: see "What can an attacker still
steal?", case 3). You change the mandate, unfreeze or cancel by handing the
server a signed file; nobody has to be present for routine payouts.

**What to know:** the project's own T2 node is a shared Azure VM; a production deployment wants
a node of its own. The plugin's status page is the natural place for the status file and the
pasted answer — that is the next step, so that owner operations need no shell on the server at
all. Signet only, today.

---

## 2. "I want the strongest form: a YubiKey for the owner key, and my own proof that the enclave is the audited code. What else do I do?"

Everything in setup 1, plus the three things below. The parts that are not done yet are named
at the end.

**1. Reproduce the build yourself.** The build runs in a pinned container on a build box
(`docker/build-enclave.sh` with `RELEASE=1`); two independent builds give the same MRENCLAVE,
which the script prints at the end of every build (`MRENCLAVE: …`; it is
`enclave_css.body.enclave_hash.m` in the output's `sigstruct.dump`) — that value is what `init`
and `attest` pin. Signing is a two-step ceremony: the build produces the enclave hash, the
ceremony key (RSA-3072, offline, passphrase-protected) signs it on the owner's machine
(`scripts/ceremony-sign.sh`), and the build box assembles the signed enclave. The Makefile
refuses a build whose MRSIGNER is not the pinned ceremony key (gate 7), whose code contains a
runtime CPU probe, or whose LVI mitigation count is below the floor.

**2. The owner key on a YubiKey 5.** Generate it on the device with PIN ALWAYS and touch ALWAYS
(the only policies `owner-cli` accepts for the owner role), then verify the slot's attestation:

```sh
ykman piv access change-pin
ykman piv access change-puk
ykman piv access change-management-key --protect --touch
ykman piv keys generate -a ECCP256 --pin-policy ALWAYS --touch-policy ALWAYS 9a ~/tee-owner/9a.pub.pem
cd owner/owner-cli/target/debug
./owner-cli piv-attest --key piv:9a --out ~/tee-owner/9a-attest
./owner-cli pubkey --key piv:9a > ~/tee-owner/exchange/owner.pub
```

Every owner signature then asks the PIN and waits for a touch. In setup 1 use `--owner piv:9a`
and `--key piv:9a`; `init` and `rotate-owner` refuse the slot unless its attestation verifies
(an imported key, or one with a weaker policy, cannot become the owner).

**3. Check the enclave again, any time.** The same nonce-and-quote round trip as at `init`,
verified on the laptop with nothing sent:

```sh
openssl rand -hex 32 > ~/tee-owner/exchange/nonce.txt
scp ~/tee-owner/exchange/nonce.txt you@your-server:tee-signer-exchange/
```

on the server `docker exec tee-btcpay-tee-signer-1 signerd quote --state-dir /var/lib/signerd --nonce-file /exchange/nonce.txt --out /exchange/quote.json`, then on the laptop:

```sh
scp you@your-server:tee-signer-exchange/quote.json ~/tee-owner/exchange/
cd owner/owner-cli/target/debug
./owner-cli attest --wallet ~/tee-owner/wallet.json --replay ~/tee-owner/exchange/quote.json --nonce-file ~/tee-owner/exchange/nonce.txt --expect-mrenclave <the release's MRENCLAVE>
```

**What you get on T2:** everything from setup 1, plus the owner key behind a physical touch, and
your own answer to "is the enclave I am talking to the code that was audited?".

**What is not done yet, honestly:** mainnet needs explicit owner sign-off and has not been
touched by anything in this repo; the operator deployment guide is a carried item;
and the project's dev T2 node is a shared Azure VM — a production deployment wants a node of its
own. If the YubiKey is shared with other uses, its PIN is device-wide: three wrong PINs block
every slot (the PUK unblocks), and the PIN typed for one key is typed into the same applet as
the others.

---

## 3. More questions

### My BTCPay was hacked — the attacker is admin. What can they actually do?

Assume they can do whatever BTCPay can do, including uploading a plugin (code execution inside
the BTCPay container) and talking to `signerd` with the token. Then they can:

- **ask the enclave to sign** — exactly as the plugin does, as often as they like. They get *as
  much as the mandate allows*: unlisted outputs up to `unlisted.maxPerTx` per transaction and
  `unlisted.maxPerWindow` per 144-block window, trusted outputs only to *your* trusted
  destinations, fees inside the bounds, and the window's total `maxOutflow` over everything. When
  the window is spent, the enclave refuses until the next one. They cannot sign a transaction
  that spends a coin that is not the wallet's, pays an unlisted address beyond the cap, uses
  another sighash, or burns more fee than the window budget allows;
- **read every file BTCPay can read** — the sealed state file included. It is sealed to the
  enclave; without that enclave on that CPU it does not open. (If they also get **root** on a T1
  server, they can read the enclave's memory — exactly as root can read today's BTCPay seed; see
  "What does root see?");
- **break things** — stop the feed, delete files, restart `signerd` with an older sealed state.
  None of that loosens the mandate. A withheld feed stops the windows from rolling (while it is withheld, the current
  window's remaining budget is all there is; when the held headers arrive, every window they begin brings its
  budget, within minutes and never more than the windows that have passed — `monitor` reports the standing feed as `FEED_STALL`); an older state is a **rollback** — but restoring the
  sidecar's state file needs root on the server, not a BTCPay login, and the restart it needs
  leaves the enclave unarmed until your key says otherwise (scenario 3 of "What can an attacker
  still steal?", also on the gaps without a TPM in `v0.1.0` and the build of 2026-12-27, #166 and #171).

What they cannot do: change the mandate (it needs your owner key's signature with the next
nonce), unfreeze, rotate the owner, or get the seed out of a T2 enclave. What you do: on the server,
**freeze** — `docker exec tee-btcpay-tee-signer-1 signerd freeze --state-dir /var/lib/signerd
--out /exchange/freeze.result.json`, no signature needed — look at the chain, clean the server,
then hand it a signed `unfreeze` file from the laptop (status file over, `--wallet-record wallet.json --out unfreeze.msg
unfreeze --key …` back; with the record the tool notes the unfreeze as yours — without it a monitor reads a reverted freeze and freezes again; with the record it also compares the frozen state with what you last saw and with the receipts, and refuses when the enclave remembers less: that state is an older one, and unfreezing it would put its older mandate back to work, issue #163. After you have found out why, `--i-have-investigated` signs anyway and is logged in the record) — or a tightening first, which applies at once.

### What can an attacker still steal?

Written the way an attacker thinks: who they are, what they do, what they get. The amounts are those of
a version 1 mandate whose `unlisted` class, the allowance to any address, is capped at 0.01 BTC
per transaction and 0.05 BTC per window of 144 blocks. The example in [`POLICY.md`](POLICY.md)
is a version 2 mandate and has no such class. Under it the attacker of case 1 can pay one of
your trusted addresses, send a coin back to the address that paid it within the `return` caps,
or use a voucher that you signed. They can pay an address of their own only if the coin came from it.

1. **Logged in as your BTCPay admin, or running a plugin they planted** (the November 2026 attack, as the press reported it). They make the enclave pay to their own addresses: 0.01 BTC per transaction, 0.05 BTC
   per window, then nothing until the next window — whether or not you are awake. They cannot take the rest
   and cannot take the seed. *Closed down to the window budget, on both tiers.* What no enclave
   closes: a BTCPay admin can also swap the store's wallet for an xpub of their own, and customers
   then pay them — future revenue, not the balance; that is BTCPay's admin access, the same as
   today, and the plugin's status page shows the mismatch.
2. **Root on your T1 server** (the hosting provider, a full compromise). They read the seed out
   of the enclave's memory and own the whole hot wallet — what is in it now and what arrives
   later — exactly as with today's BTCPay. *Not closed on T1* — which is why T1 is the project's
   build-and-test tier and not offered for money. On T2 the seed is unreadable.
3. **Root on your T2 server.** They cannot read the seed and cannot make the enclave sign a
   transaction outside the mandate's shape. What they can do: let the enclave pay a window's
   budget to them, restore an older copy of the enclave's state file, restart it, and collect the
   same window again — a restart takes seconds. Assume root drains the hot wallet's balance, a
   window at a time — *that was the gap R7 closes.* Restoring an old state file needs a restart,
   and a restarted enclave judges and signs nothing until you approve that start with your key
   (`arm`): root gets a silent enclave, not a drain, while you are away. **Without a TPM this does not hold on `v0.1.0` and the build of 2026-12-27** (both gaps are closed in the build the project's node runs since 2027-01-01, `21c11dca…`). There root can create an empty wallet of their own in the restarted enclave, and that counts as your approval too ([#166](https://github.com/postcryptum-research/tee-signer/issues/166)): the window's budget of such a wallet can be spent again after every restart, without you. And a start you do approve can cost the whole balance, because the approved copy also accepts states that another start has sealed ([#171](https://github.com/postcryptum-research/tee-signer/issues/171)). With both fixes a limit stays. Your approval belongs to one running copy and does not end the
   approval of an earlier one, so every start you approve can leave one more copy signing, each with its own budget
   in every window, until the mandate expires, the machine is reset or you move the coins; a copy root keeps idle
   and feeds the blocks later can spend one budget for every window since the two parted, within minutes, before the
   first alarm; a freeze or a tightening reaches only the copy root passes it to (#141; a wallet born with the TPM's
   chain index does not have this). What remains, per start you approve after a rollback you did not notice: one
   window's budget for every window begun since the copy and the state it replaces parted, and at least one (root can feed
   the blocks that already exist one window at a time, #138) — `arm` refuses when
   the enclave remembers fewer operations than you last saw, unless you override it in writing.
   *Pause build only: an `AUTO_ARM` build forfeits this, and the loss bound against root reverts
   to the hot-wallet float.* Keep the float small anyway: move what you do not need to cold storage
   (a trusted destination; the sweep is a payout you or a script create in BTCPay).
4. **Your laptop stolen or controlled.** Routine payouts need no laptop, so nothing changes
   there — unless you run `owner-cli monitor` on it: then it also holds the signer's token and a way to its port, and
   the thief can ask for payouts inside the mandate, as root on the server can (case 3). Take that machine's SSH key off the server. With your owner key in hand — the keyfile and its passphrase, or the YubiKey and its PIN
   while you are not there — they can submit a *loosening* (a bigger budget, their address as
   trusted), which waits the timelock and which you cancel with the recovery key. **If your mandate
   has vouchers on (version 2), the owner key also signs payments:** with the key *and* access to
   the server they pay any address up to `voucher.maxPerWindow` per window at once — no timelock, no
   cancel. **If they are also root on the server, that cap does not hold them:** root restarts the signer
   on an old copy of its state, the owner key signs the `anchor` that a rolled-back signer asks for, and the
   window is empty again — at least one cap per restart, up to the whole balance (the same for the `unlisted`
   budget of a version 1 mandate). Against a thief who is not root, your answer is `owner-cli recover` with the recovery key: it replaces the owner key at once
   and voids whatever is pending. Against one who is also root it does not hold: root restores a copy of the state from before the
   `recover`, in which the stolen key is still the owner key, and the thief signs that copy's `anchor`. If they may be
   root, move the coins: restore the seed from the recovery blob on another machine and send everything to a
   wallet with a new seed (["The server died…"](#the-server-died--the-disk-is-gone--the-provider-deleted-the-vm-are-the-coins-lost)). If the laptop may be controlled, do not open the recovery key on it: the recovery
   blob is there too, and the two together are the seed. Use another computer, with a copy of `wallet.json`. A `freeze` does not hold (the stolen owner key unfreezes), and the
   zero cap is refused while the thief has a change pending. A controlled
   laptop can also show you one mandate and have the device sign another; a device with its own
   display is a later round.
5. **The recovery key and the recovery blob, stolen together.** That is the seed: the whole hot
   wallet. Keep them on different media in different places. The setup above opens the recovery key on your laptop, next to
   `wallet.json`, which holds the blob: a laptop that is controlled at that moment has both. A separate machine for the
   recovery key would remove that; the project does not require one.
6. **Physical access to the CPU, Intel-level attacks** (side channels, microcode). Out of scope on
   every tier.

Everything else an attacker on the server can do — ask for signatures, delete files, stop the
daemon, withhold block headers, set the clock — ends in a refusal or a pause.

### What holds while I sleep?

Nothing here asks you to wake up and press something. Against anyone who comes in through
BTCPay — the attack that happened — the mandate is the hard bound: the enclave will not sign
beyond it, at 3 a.m. or at noon, and by the time you look in the morning the loss is one
window's budget, not the wallet. A thief with your *owner* key can change nothing before the
mandate's timelock runs out; the timelock is yours to set (`timelockBlocks`: a day, a week —
longer than your longest absence), and the recovery key cancels. The timelock is counted in blocks the signer has seen, so it lasts its full length only while the signer keeps up with the chain. A thief who has the owner key and root can start an old copy of the state, or hold blocks back from the signer, and the change is then in force at once. When the signer has seen no new block for the length of the timelock (the node down or cut off), root is not needed for that. (One exception, yours to choose:
a version 2 mandate with vouchers on. There the owner key signs payments, and a thief who has it
and the server pays up to the voucher cap per window without waiting.) Against root on the server: a
rollback needs a restart, and a restarted enclave signs nothing until you approve that start with
your key — at 3 a.m. it simply waits (scenario 3; pause build only, `AUTO_ARM` forfeits it; without a TPM only from the build with the fixes of #166 and #171 on).

### How do I watch for a change I did not sign? (`owner-cli monitor`)

A timelock gives you time only if you look within it. `owner-cli monitor` is the tool that looks; whether
to run it, and how often, is your choice — the signer works the same without it.

It is the one command here that needs a live connection to the signer, so it needs two things the steps
above did not: a **tunnel** and the signer's **token**. Both on your own machine, never on the BTCPay server:

```bash
# on YOUR machine. 1) the tunnel: your port 7390 becomes the server's loopback port 7390, where signerd listens
ssh -N -L 7390:127.0.0.1:7390 <user>@<server> &
# 2) the token signerd minted (the one the plugin uses), copied once into a file only you can read
ssh <user>@<server> docker exec tee-btcpay-tee-signer-1 cat /var/lib/signerd/token > ~/tee-owner/token && chmod 600 ~/tee-owner/token
# 3) the monitor: one pass every 5 minutes, one journal line per pass
./owner-cli --signerd http://127.0.0.1:7390 --token-file ~/tee-owner/token --wallet-record ~/tee-owner/wallet.json monitor --wallet ~/tee-owner/wallet.json --mandate ~/tee-owner/mandate.json --journal ~/tee-owner/monitor.jsonl
```

The token lets its holder ask the signer for a signature inside the mandate and send a freeze — what
BTCPay itself can do, nothing more; it signs no mandate change. `--once` makes a single pass and exits
0 (OK), 1 (WARN) or 2 (ALARM), for a timer of your own. By default the chain is read from a public
signet explorer; `--node-rpc` and `--node-cookie` point it at your own node instead.

What the tunnel adds to your machine: the token and a way to the signer's port, so whoever takes the machine
can ask for payouts inside the mandate ("What can an attacker still steal?", case 4). Two things keep that
small. The monitor needs only the port, not a shell — and an account that may run `docker exec` is as good as
root — so give the tunnel an SSH key of its own that the server limits to forwarding that one port (OpenSSH's
`authorized_keys` options `restrict,port-forwarding,permitopen="127.0.0.1:7390",command="/bin/false"`; the last one matters: `restrict` alone still lets the key run commands; `ssh -N` asks for none. We have not tried this line
ourselves). And `ssh -N -L` in the background does not come back after the laptop slept: three passes later
that is `STATUS_SILENT`, an alarm every morning, soon ignored — run the tunnel under something that restarts
it (`autossh`, or a user service with a restart rule). The tool keeps a small `wallet.json.lock` beside the
record, so that the monitor and a command you run at the same time do not overwrite each other's change. Three
commands write the record without that lock — `arm`, `anchor` and `attest --pin`: do not run one of them while you
sign something in another window, or the other change can drop out of the record (the monitor would then report it
as `POLICY_DIFFERS`).

Each pass it reads the signer's status **only as signed by the enclave's stamp key** and compares it with
your wallet record, the way `status`, `arm` and `anchor` do: the three counts first, then the policy. On an ALARM it sends a freeze (`--no-freeze`
turns that off) — a freeze only stops signing, and lifting it takes your owner key.

| code | verdict | what it means, what to do |
|---|---|---|
| `POLICY_DIFFERS` | ALARM | the enclave holds a pending mandate change, a pending owner-key rotation, another owner or recovery key, another mandate than your record signed, or a freeze of yours lifted. If it is yours — signed on another machine or without `--wallet-record` — run `status` with the record you signed it with and give the monitor that record. If it is not, someone has your owner key, and what helps depends on what you see. A change still **pending**: `cancel --key <owner or recovery key>` before its height buys time only — the thief still has the key and can hand the change in again; `recover` with the recovery key voids what is pending and replaces the owner key in one step. A change **already in force**, or a lifted freeze: a cancel does nothing, and `recover` replaces the key but leaves the thief's mandate in force — keep the signer frozen (the monitor froze it), `recover`, sign your own mandate again with the new key, and `unfreeze` only when the status shows yours installed. An owner key **already replaced**: only the recovery key still works (`recover`). And whoever handed the change in had the signer's token or a shell on the server, so root cannot be ruled out — against root `recover` does not hold ("What can an attacker still steal?", case 4): restore the seed on another machine and move the coins to a wallet with a new seed. |
| `STATUS_BEHIND_RECEIPT` | ALARM | the enclave attests a lower `seq` than a receipt it signed itself carries: it runs on a state from before that signing. Unlike `COUNTS_BEHIND` this needs nothing from your record, so a restored old `wallet.json` sees it too. Root who keeps the signed payments back, and so their receipts, is not seen by it. After a rollback you accepted, the alarms do not end on this wallet. This code stays until the signer's `seq` has passed that receipt's, and from the first new payment on `SEQ_FORK` stays for good, because two payments then carry one `seq`. The monitor freezes the signer again in every pass, so an `unfreeze` lasts only until the next one. Move the coins to a new wallet, and run the monitor with `--no-freeze` only until that is done. With `freshness.required` the signer gets no token from the monitor during an alarm: there, restore the seed on another machine and move the coins from it. |
| `COUNTS_BEHIND` | ALARM | the enclave attests a lower `seq`, `ops` or `nonce` than your record has seen: a signer restarted on an older state. Do not approve a start (`arm`, `anchor`) before you know why ("Before I re-arm or re-anchor, the tool now shows counts and a policy…"). |
| `NOT_ARMED` | WARN | the signer restarted. On a wallet bound to the TPM nothing waits for you: the signer approves the start itself, with the counter's proof, at its next block or payout; if the warning stays while new blocks arrive, the proof does not agree with the state, and that is `anchor` — after you know why. On a wallet without a TPM the signer waits for your `arm` and refuses every payout until then; a restart you did not make is worth a look at the server first. |
| `TPM_NOT_FRESH` | WARN; ALARM when it stays for `--stall-after` passes while a block is waiting | on a wallet bound to the TPM the signer is armed from its last start, but its last call that needed the TPM's proof was refused (the refusal is per call, so `boot_armed` stays `true`). Four readings: another copy of the state is running and has moved the TPM (look for a second signer process or container on the server); the state file was replaced by an older one; a state was written and the TPM's update after it failed; or one TPM read failed or gave no proof, which clears at the next block. The daemon's log names the refusal (`STATE_STALE`, `STATE_ROLLBACK`, `TPM_REQUIRED`, `TPM_PARSE`, `TPM_NONCE`) and tells them apart. Find out which before any `anchor`: an `anchor` makes the state this signer holds the current one. Between two blocks nothing asks the enclave for a proof again, so a pass counts towards the alarm only when the enclave's best height is below the chain tip the monitor read itself: then the header feed has asked since and was refused again. Without a tip of its own the monitor only warns. Seen in the fork drill of 2027-01-02 (`deploy/README.md`); issue #187. |
| `MANDATE_FILE_DIFFERS` | WARN | the `--mandate` file is not the mandate the enclave has installed — for instance you edited it for the next mandate, which is not signed or still waits. The caps and the end of the mandate in the report are then the file's: give the monitor a copy of the mandate in force. |
| `STATUS_UNATTESTED`, then `STATUS_SILENT` | WARN, ALARM after 3 passes in a row (`--stall-after`) | the server returned no status, or one the enclave did not sign. While the status is silent a pending change cannot be seen and its timelock runs: look at the server. |
| `MANDATE_ENDING`, `MANDATE_EXPIRED` | WARN | the mandate's `notAfterHeight` is 1008 blocks away or fewer (`--mandate-end-warn`), or passed: after it the enclave refuses every payout. A mandate with a later end is a loosening and waits the timelock first, so install it in time. |
| `WITHDRAWN_BUILD` | WARN | the wallet's build is on the tool's list of withdrawn builds for this kind of wallet (`docs/RELEASES.md`, column "Withdrawn"). The note says the day, the reason and the date of the list the tool carries. Move the wallet to a build that is not withdrawn: a new measurement is a new wallet, so create it and send the coins there. `attest` prints the same line; `init` refuses to write a record for such a build. The list is compiled into `owner-cli`, so it is as new as your copy of the tool. `attest` says its date at every run. |
| `SPEND_WITHOUT_RECEIPT`, `CAP_EXCEEDED` | ALARM | the chain shows a spend of the wallet that no receipt of the enclave names, or more outflow in a window than the mandate allows. |
| `RECEIPT_SIG`, `SEQ_FORK`, `SEQ_REGRESSION`, `OPS_REGRESSION` | ALARM | the receipts do not verify or do not form one sequence: the signs of a state rolled back. |
| `FEED_STALL`, `CHAIN_REORG` | WARN then ALARM, ALARM | the signer has stopped following the chain, or froze itself on a deep reorg (see "Why was my payout refused?"). |
| `WITNESS_WITHHELD` | with an ALARM | a mandate with `freshness.required` signs only while the monitor keeps issuing tokens; a pass that ends in ALARM issues none, so signing stops `maxTipLag` blocks after the last token. |
| `WITNESS_SKIPPED` | WARN | the pass had no complete view of the chain — no tip, or a tip without the scan of the wallet's addresses (a block explorer that failed in the middle) — so it issued no token; the next complete pass issues one. |
| `CHAIN_SOURCE`, `SIGNERD_UNREACHABLE`, `STATE_WRITE` | WARN | the monitor could not read its chain source, reach the signer or write its own files; the checks that needed them were skipped this pass. |

Three limits, said plainly. The monitor sees what the server shows it: a server that answers nothing is a
warning and then an alarm, not a proof of anything. And it compares with the record you gave it: after
you sign a change yourself, the monitor must read the same `wallet.json`, or it will raise
`POLICY_DIFFERS` on your own change. Third: the signature on a status says which enclave wrote it, not that
no other copy of it runs ([#141](https://github.com/postcryptum-research/tee-signer/issues/141)). On a wallet
without a TPM chain index, a thief who has the owner key and is root can hand a change to one copy and show the
monitor another, which follows the chain and knows nothing of the change; the first sign is then the payment
on the chain. Without a tunnel you can make the same comparison by hand whenever
you carry a status file: `./owner-cli --status-file ~/tee-owner/exchange/status.json --wallet-record
~/tee-owner/wallet.json status` prints `POLICY DIFFERS` for every difference.

### What exactly does the enclave refuse?

Anything it cannot prove. The reasons are stable identifiers ([`POLICY.md`](POLICY.md) §6), and
every one of them has a refusal vector in the test suite. The classes:

| Class | Reasons | Typical cause |
|---|---|---|
| the PSBT itself | `PSBT_PARSE`, `UNKNOWN_FIELD`, `TX_VERSION`, `SIGHASH`, `TOO_MANY_INPUTS`, `TOO_MANY_OUTPUTS`, `OVERFLOW` | a malformed or exotic PSBT; a sighash other than `ALL` |
| inputs | `INPUT_NO_PREVTX`, `INPUT_PREVTX_MISMATCH`, `INPUT_NOT_OWN`, `INPUT_FOREIGN_FORBIDDEN`, `INPUT_SCRIPT_TYPE` | a missing full previous transaction (the enclave never trusts a host-asserted amount); a coin that is not the wallet's; a PayJoin input (`rules.payjoin = none`) |
| outputs | `OUTPUT_SCRIPT_TYPE`, `CHANGE_INDEX_BEYOND_GAP`, `OPRETURN_FORBIDDEN` | change, or a payment to an address of this wallet, at an index far beyond the sealed bound (the bound follows the coins you spend by at most `ownIndexGap` per payout, so a wallet with many new receive addresses can be behind: pay to a change address or try again after a few payouts); an `OP_RETURN` the mandate does not allow |
| caps | `CAP_TX`, `CAP_WINDOW`, `CAP_UNLISTED_TX`, `CAP_UNLISTED_WINDOW`, `CAP_TRUSTED_TX(label)`, `CAP_TRUSTED_WINDOW(label)` | the payout, or the window's running total, is above the mandate |
| caps | `TRUSTED_USAGE_FULL` | the payout goes to a trusted destination with no spending in the window yet, while 64 trusted labels already hold spending there (labels an earlier update removed keep theirs until it leaves the window). Nothing is lost: retry after the oldest of them has left the window, at most a window and a sixth later |
| fees | `FEE_ABS`, `FEE_RATE`, `FEE_WINDOW` | BTCPay's fee estimate is above the bounds (the rate is checked against a lower-bound size, so a fair fee on a large transaction can be over-refused — `maxFeeAbs` is the hard backstop), or this fee would take the fees of the window above `maxFeePerWindow` |
| state | `NOT_ARMED`, `FROZEN`, `MANDATE_EXPIRED`, `CHAIN_STALE`, `CHAIN_REORG`, `STATE_UNSEALABLE` | the signer was restarted and you have not approved the start yet (`owner-cli arm`); someone froze the signer; `validity.notAfterHeight` passed; the enclave has no block header at all (not on an installed wallet); a reorg deeper than `maxReorg` happened; the sealed state does not open |
| freshness | `FRESHNESS_MISSING`, `FRESHNESS_SIG`, `FRESHNESS_TIP`, `FRESHNESS_SEQ_BEHIND` | only if `freshness.required` is set in the mandate — a developer option, off and not part of the product (`DESIGN.md` §3) |
| owner messages | `POLICY_SIG`, `POLICY_NONCE`, `POLICY_NETWORK`, `POLICY_WALLET`, `POLICY_PENDING`, `ARM_CHALLENGE`, `ARM_SEQ_BEHIND` | signed by a key that is not the owner (a retired key, a pending one), a wrong nonce, a mandate for another wallet, a second change while one is pending; an `arm` for another start (a replay), or an `arm` that says you saw more operations than the enclave remembers (a rollback) |

A refusal charges nothing to the budget. The reasons come back to the plugin (BTCPay logs them
as `tee-signer: enclave refused …`), to `owner-cli sign`, and to `signerd`'s log.

### Why was my payout refused? What do I do?

Look at the reason. `CAP_UNLISTED_TX`: the payout is above the per-transaction cap for unlisted
destinations — split it, or raise the cap (a loosening: it waits the timelock). `CAP_WINDOW` /
`CAP_UNLISTED_WINDOW`: the window's budget is spent — wait until earlier payments leave the
window (the budget a payment used comes back 145 to 156 blocks after it for a window of 144;
`status` shows what is counted now), or raise the budget (timelocked). `FEE_RATE`: lower
the fee target in BTCPay, or the plugin's fallback fee rate. `FROZEN`: find out who froze and why
(the monitor's journal says) before you `unfreeze`. `MANDATE_EXPIRED`: install a new mandate with
a later `notAfterHeight`. `CHAIN_STALE`: the enclave has no block header at all, which does
not happen on an installed wallet. A header feed that stands still has no refusal of its own: the window stops
rolling, so a spent budget does not come back, and `monitor` reports `FEED_STALL`. `CHAIN_REORG`: the chain is
frozen after a reorg deeper
than `maxReorg` — the only policy update the enclave accepts now is a checkpoint re-pin (the checkpoint
fields only, to a header of the live chain; it applies at once and ends the freeze); if a pending update
was queued before the freeze, `cancel` it first (`POLICY_PENDING` tells you), then re-pin. `INPUT_NO_PREVTX`: the PSBT lacks full previous
transactions — the plugin always includes them; a PSBT built elsewhere must too.

BTCPay's payout processor retries on its schedule; after ten refusals it disables itself for that
payout, as the stock processor does.

**A payout that stays `AwaitingPayment`.** The plugin's processor retries every minute and logs
each attempt in BTCPay's log as `tee-signer: …`. Refusals that clear by themselves (the window's
budget, `FROZEN`, `NOT_ARMED`, a stale header feed) and "not enough funds" are retried for as long
as it takes and never switch the processor off; a refusal that can never clear (an amount above a
per-transaction cap, a destination the mandate forbids) switches the processor off *for that payout*
after ten attempts — the log says so; cancel it and create a correct one. If the store's balance is
below what a block explorer shows for the wallet, rescan (step 5 above). Restarting BTCPay does not
touch the enclave (the sidecar keeps running, no `arm` is needed); restarting the sidecar does.
A payout is never signed twice: when the node refuses the broadcast, the enclave is not asked again.
The payout stays `InProgress` under the transaction's id, BTCPay tries the same transaction once more,
and the coins it spends are left out of later payouts. **Your step if the node still does not have
it:** the plugin's log line ("broadcast refused by the node" or "the broadcast … did not complete")
ends with the raw transaction; send those bytes yourself — on the node `bitcoin-cli sendrawtransaction
<hex>`, or the broadcast page of a block explorer of that network. Do not cancel the payout and create
it again unless the transaction can no longer be valid. The coins of the unsent transaction are kept
out of later payouts, so a second payout is built from other coins and the first transaction stays
valid next to it: if it reaches the node later — its bytes are in the log — **the payee is paid
twice**, each payment signed inside your mandate's limits. If the transaction can no longer be valid
(an input was spent elsewhere, or the node's policy will never take it), restart BTCPay: that
releases the coins it held, and until then a payout that needs them fails with "CreatePSBT failed"
and a log line that names the held transactions. Then cancel the payout and create it again; that
costs a second signature and a second charge of the window.

### How do I pay an address that is not on my list — a refund, a new supplier — without an "any address" budget?

*Version 2 mandates (REQ-r20). In the source from the R20 change, and on the project's node since the build of
2026-12-27; a node on an earlier build knows version 1 only.*

A version 2 mandate has no `unlisted` budget. An address you did not list is paid in one of two ways
([`POLICY.md`](POLICY.md), "`destinations`, version 2"):

- **A return.** A coin a customer paid goes back to the address it was paid from. Turn it on with
  `"return": { "maxPerTx": …, "maxPerWindow": … }` in the mandate. No signature of yours per refund; the caps are what
  a compromised server could send back in a window.
- **A voucher.** Your signature on one payment: one address, a maximum amount, a last block height. The class is on
  with `"voucher": { "maxPerWindow": … }`.

Neither is on unless you write it; `owner-cli policy-build`, `policy-show` and `policy-sign` print what each class
gives away before you sign the mandate.

**What turning vouchers on costs you: your owner key becomes a key that pays.** Without vouchers a stolen owner key
can only submit a change that waits the timelock, and you cancel it (the timelock is counted in blocks the signer has seen: against a thief who is also root, or on a signer that stood still that long, it does not hold). With vouchers on, whoever holds the owner key
*and* can reach the signer (the server) pays any address up to `voucher.maxPerWindow` per window, at once: a voucher
does not wait and the recovery key cannot cancel it. **The cap is the limit only while that thief is not root on
the server.** Root can restart the signer on an old copy of its state; the signer then refuses to work until the
owner's `anchor`, and the stolen owner key signs it. The window comes back empty, so each restart gives the cap at least once
more, up to the whole balance. So set that cap to what you can lose in one window, keep on the hot wallet only what
you can lose altogether, and keep the owner key on a YubiKey (touch for every signature). If the key is gone and the thief is not root, the answer is
`owner-cli recover` with the recovery key: it replaces the owner key at once and voids whatever is pending, and
vouchers of the old key are refused from then on. A thief who is also root can undo it (root restores a copy of the
state from before the `recover`, and the stolen key signs that copy's `anchor`): there, restore the seed from the
recovery blob on another machine and send everything to a wallet with a new seed. `freeze` does not hold against this thief (the owner key
unfreezes), and a zero cap is refused while a change of theirs is pending (`POLICY_PENDING`).

**Signing a voucher** (on your machine; no connection to the server is made):

```bash
owner-cli voucher --wallet wallet.json --key piv:9a \
    --to tb1q… --max-amount 250000 --not-after 340000
```

`wallet.json` is your wallet record (it names the enclave the voucher is for). `--not-after` is a block height: the
enclave refuses the voucher after it, and refuses one that reaches more than 2 016 blocks (about two weeks) above its
chain tip. With `--status-file <status.json from the server>` before the word `voucher`, the command checks both
against the height in that file — as the enclave signed it, verified under the identity key in `wallet.json` (a status
that does not verify is refused, `STATUS_UNATTESTED`) — and signs nothing if the voucher could not pay (`VOUCHER_EXPIRED`,
`VOUCHER_TOO_FAR`); without it, it says that the height was not checked. You enter the PIN and touch the key as for any owner signature. The command prints `voucher hex: …`; that
line is what pays. It is not a secret — it pays only the address in it — and the enclave pays it once.

**Paying with it, and returning a coin, from your machine:**

```bash
owner-cli psbt-build --wallet wallet.json --utxo <txid>:<vout> --index <n> \
    --to tb1q… --amount 200000 --fee 500 --voucher <the hex>
owner-cli psbt-build --wallet wallet.json --utxo <txid>:<vout> --index <n> \
    --to <the address that paid> --amount 200000 --fee 500 --return-to-payer
```

then `owner-cli sign`, `finalize` and `broadcast` as for any payment. With `--return-to-payer` the tool fetches the
transactions that funded the customer's payment from the block explorer and attaches them; the enclave hashes them
itself and trusts none of it. The tool refuses here, in words, what the enclave would refuse: a payment that came
from several addresses (that refund needs a voucher), a coin on the change branch, an amount above the voucher.

**What the BTCPay plugin does with such a payout** (the version 2 plugin; installed on the project's node on 2026-12-27, `deploy/README.md`).
It asks the enclave plainly first, and only when the answer is `DEST_UNKNOWN` looks for what the payout can ride on:

- *A voucher you gave it.* On the plugin's page (**tee-signer → Payouts to addresses that are not on the mandate's
  list**) paste the `voucher hex` line and press **Add voucher**; from a script, `POST
  /plugins/teesigner/api/{storeId}/vouchers` with `{"voucher": "<hex>"}`. The waiting payout to that address is paid on
  the processor's next run (within a minute; in a store whose processor signs a batch of other payouts every run, in
  the first run that signs none), and the voucher leaves the list. The plugin's **Send through the
  enclave** page has a voucher field for a single payment.
- *A refund to the payer, with nothing from you.* When the payout's address is the one a received payment came from,
  the plugin spends that very coin in the payout and the enclave returns it there. For this the plugin keeps the
  transactions that funded each payment **from the moment the payment is first seen unconfirmed**; that is the only
  moment a stock BTCPay lets a plugin ask the node for them.
- *Neither:* the payout stays pending, nothing is signed, and the BTCPay log names it once, with the cause: `payout …
  goes to an address that is not on the mandate's list and …: it waits for the owner's voucher`. After that one line a
  minute counts them (`N payout(s) wait for the owner's voucher`) until the voucher is there. A waiting payout is
  never switched off and does not hold up the payouts behind it. A fee above the mandate's bounds at that moment
  (`FEE_RATE`, `FEE_ABS`) does not change this: the fee is the node's estimate, and the payout is asked again. The
  one exception is a payout the enclave would refuse with a voucher too, such as an amount above `limits.maxPerTx`
  (`CAP_TX`): asked alone it is counted, and the tenth count switches the processor off for it.

A refund to the payer falls back to a voucher in these cases, each named in the log: the customer paid from several
addresses or asks for the refund to another address; the refund is larger than any one coin that address paid; the
payment arrived while BTCPay Server or NBXplorer was not running and the node can no longer find what funded it; the node is pruned
and no longer has the block of a transaction that funded the payment; the mandate has no `return` class, or the refund
is above its `maxPerTx` (the enclave refuses the return, the log gives its reasons, and the payout waits for a voucher
like any other — it is not switched off). **On a pruned node the pruned-block case is the usual one, not a rare
one:** the plugin returns a coin only to a payer whose own coin is younger than the blocks the node keeps, and older
payers take the voucher path. How far back that is depends on the storage option you chose for BTCPay Server; on
mainnet its own figures are about 2 weeks of blocks at 5 GB, 3 months at 25 GB, 6 months at 50 GB and a year at 100 GB
(signet blocks are far smaller, so our 5 GB test node keeps much more). You can still return such a
coin yourself with `owner-cli psbt-build --return-to-payer`, which asks a block explorer. Sweeps to trusted destinations work as before.

**Three things to know.**

1. *Keep your own money on the change branch.* A return goes to whoever can spend the paying address. If you top the
   wallet up from another wallet whose key is on the server, and send to a **receive** address, root on the server
   can "return" that coin to the other wallet, within the return caps. `owner-cli address --wallet wallet.json`
   prints a change address by default; a coin there is never returned. BTCPay's own *Receive* page hands out
   receive-branch addresses, like invoices.
2. *"Used" means the enclave signed, not that the payment confirmed.* If the server reports a failure after a
   voucher payment was signed, look for the transaction (the receipt and `owner-cli monitor` name its txid) before
   you sign a second voucher for the same payment: both would pay.
3. *At most 256 vouchers can be paid and unexpired at once* (`VOUCHER_LIST_FULL` after that). Short lifetimes keep
   the list short.

`owner-cli monitor` reports every new return and every new voucher payment with its txid, and the totals of both.

**Upgrade order:** move to an `owner-cli` of the R20 change before the enclave is upgraded — the newer tool reads
the receipts of both builds, the older one does not read the newer receipts.

### Why does a mandate change wait a day? Which changes apply at once?

A **tightening** — every field moving in the restrictive direction (lower caps, a shorter
validity, a longer timelock, `payjoin` toward `none` …) — applies the moment the enclave verifies
your signature. A **loosening** — anything else, including a new trusted destination, a higher
cap, a changed witness key, a new owner — becomes *pending* and activates only at
`best_height + timelockBlocks` of the mandate that is installed. The classifier fails toward
loosening: a field it cannot prove tighter makes the whole update wait.

**Any change to the list of trusted destinations waits** (since R17): adding an entry, removing
one, or changing its address or descriptor in any way, a narrower one included. A removed or
narrowed entry sends its addresses into the unlisted class, under that class's caps and with
nothing counted against them yet, so it is not a restriction for those addresses. **To stop
payments to a trusted destination at once**, lower its two caps to `0` in the mandate file
(`maxPerTx` and `maxPerWindow`) and submit the update: that is a tightening, it applies
immediately, and every payout to the destination is refused `CAP_TRUSTED_TX(label)`. Remove the
entry afterwards if you wish; that update waits the timelock like any other change of the list.

The point: a thief with your owner key can only submit a loosening, and during the timelock you
(or the recovery key) **cancel** it. That time is counted in blocks the signer has seen: a thief who is also root on the server, or a signer that stood still for a timelock, leaves you none. (With vouchers on in a version 2 mandate the owner key also signs
payments, which do not wait: see "How do I pay an address that is not on my list" above.) One mandate change in
flight at a time (a new owner key can wait beside it): while one is pending, every
further update is refused (`POLICY_PENDING`), tightening included — your answer to a change you
did not make is `freeze` + `cancel`, never a tightening over it. `status` shows the pending hash
and height; so does every receipt.

### How do I change the mandate, day to day?

The same three places as in setup 1. On the server, the installed mandate and the status to files:

```sh
docker exec tee-btcpay-tee-signer-1 signerd policy --state-dir /var/lib/signerd --out /exchange/policy.json
docker exec tee-btcpay-tee-signer-1 signerd status --state-dir /var/lib/signerd --out /exchange/status.json
```

On the laptop: see the difference field by field, sign, carry the message back:

```sh
scp you@your-server:tee-signer-exchange/policy.json you@your-server:tee-signer-exchange/status.json ~/tee-owner/exchange/
cd owner/owner-cli/target/debug
./owner-cli policy-show --installed-file ~/tee-owner/exchange/policy.json --json ~/tee-owner/mandate-v2.json
./owner-cli --status-file ~/tee-owner/exchange/status.json --wallet-record ~/tee-owner/wallet.json --out ~/tee-owner/exchange/policy-v2.msg policy-sign --json ~/tee-owner/mandate-v2.json --installed-file ~/tee-owner/exchange/policy.json --key tpm:0x81000100
scp ~/tee-owner/exchange/policy-v2.msg you@your-server:tee-signer-exchange/
```

On the server:

```sh
docker exec tee-btcpay-tee-signer-1 signerd submit --state-dir /var/lib/signerd --file /exchange/policy-v2.msg --out /exchange/policy-v2.result.json
```

`policy-sign` shows the same difference again before it signs, against the installed mandate **as the enclave
attests it**: the mandate in `policy.json` is used only if its hash is the `mandate_hash` of the signed status, so
take both files together (an older `policy.json` is refused, `POLICY_SHOWN_MISMATCH`). Nothing is signed
without `--wallet-record` (`POLICY_UPDATE_UNVERIFIED`; for an install `POLICY_INSTALL_UNVERIFIED`), and nothing while a change is
pending (`POLICY_PENDING`: cancel it or wait for it). If the status says that nothing is installed while your record
holds a policy, the tool stops (`POLICY_INSTALL_OVER_HISTORY`): a state from before your install is answering —
look at the server; `--nonce 0` repeats an install message that was lost. The other way round — `--nonce 0` typed
while the status shows an installed mandate — is refused too (`POLICY_ALREADY_INSTALLED`): the signer takes no
install over an installed mandate; leave `--nonce` out for a change. When the change loosens the mandate the
tool says so and waits for you to type `LOOSEN`; in a script, where there is no terminal, the same is said with
`--confirm-loosening`. `policy-show` stays as a look without a key.

One limit of that last check, said plainly. It rests on your record holding history. A record with none — a copy
of `wallet.json` made right after `init` and restored later — looks to the tool exactly like a wallet before its
first install. On a wallet **born bound to a TPM** the enclave itself refuses an install over an installed state
(the counter's proof and the chain index say the state is old). On a wallet **without a TPM** nothing does: a
server that restarts the signer on the state from before your install gets your next mandate as a first install,
with no difference shown and no timelock. What closes it is a counter the server cannot turn back — the TPM
binding at `init`. **We recommend a wallet that is born with the TPM's chain index. A later `anchor` cannot add it: it gives the
counter alone, and on the counter alone root can make several copies of one state sign without any approval of
yours. Whoever runs a wallet without a TPM binding does so at their own risk**, and this limit is part of that risk. Without a TPM, two things narrow it, and both are yours to do:

- **Copy `wallet.json` again after the install** (the setup's step 4 says the same). From then on the record holds
  a policy, and a restored copy of it stops the tool with `POLICY_INSTALL_OVER_HISTORY`. Only a copy from before
  the install is blind.
- **Read the line the tool prints at an install.** At nonce 0 `policy-sign` says `FIRST INSTALL: the signer says
  that no mandate was ever installed on this wallet` before it asks for the key. You know what the tool cannot
  see: if this wallet ever had a mandate, or has ever paid out, do not sign.

The result file says applied (a tightening) or pending with its activation height (a
loosening). The file is intent; the sealed state is law: editing a JSON file changes nothing
until it is signed with the next nonce and accepted. Keep the mandate JSON you signed next to
`wallet.json`.

### How do I move to a new enclave build (a new MRENCLAVE)?

A new build is a new wallet: the sealed state of the old enclave cannot be opened by the new one,
by design. So an upgrade is a retire-and-reinit, and the coins of the old wallet have to be moved.

1. **Empty the old wallet first**, while it still runs: a payout of the balance to a destination you
   control (within its mandate: a trusted destination, or the unlisted caps), or later from the
   recovery blob into any BIP84 wallet ([CONTINUITY.md](CONTINUITY.md)) — a new enclave can never
   reopen the old state.
2. **Server:** load the new sidecar image (`docker load -i …`), stop the sidecar, set the old state
   aside inside its volume, start on the new image:
   ```sh
   docker stop tee-btcpay-tee-signer-1
   docker run --rm -v tee-btcpay_tee_signer_datadir:/v ubuntu:22.04 sh -c 'mkdir -p /v/retired-<old-mrenclave>-<date> && mv /v/state.sealed /v/receipts.jsonl /v/token /v/retired-<old-mrenclave>-<date>/'
   TEE_FRAGMENT=opt-add-tee-signer-t2.custom TEE_EXTRA_FRAGMENTS=opt-save-storage-xxs btcpay/docker/stack.sh up --no-deps tee-signer
   ```
   The sidecar starts with an empty state and mints a new token; the old token stops working.
3. **Laptop: set the old record aside first.** `mv ~/tee-owner/wallet.json ~/tee-owner/wallet-<old fingerprint>.json`,
   and keep it next to the new one: it holds the recovery blob of the old seed, which you still need if any coin is
   left on the old wallet. (`init` refuses to write over an existing file, for this reason.)
4. **Init, verify, mandate, BTCPay:** setup 1 steps 3–7 again (`init`, `quote`, the laptop's
   verification against the new build's MRENCLAVE, `recovery-verify`, the mandate signed at nonce 0,
   the store wallet re-imported with the new xpub, the plugin given the new token). A rescan (step 5)
   if coins arrived before the import. Then the restart drill of step 8 once, so you have seen the
   pause and the `arm` on this build.

The project's own run of this on 2026-11-10 is `scripts/t2-r7-redeploy.sh` (the dev stack: the
laptop carries the files through a relay box); it is a worked example, not a product tool — and not
idempotent: a second run retires the wallet it just created. The later runs with a ceremony-signed build
and the vTPM anchor (2026-11-19 and 2026-11-21, the second one with a halt and a stamped resume) are
recorded step by step in `deploy/README.md`.

### How do I upgrade the plugin?

Build the DLL (`btcpay/docker/Dockerfile.plugin-build`, a container with the .NET SDK; nothing is
installed on the server), carry it to the server's `tee-signer-btcpay/plugin/` with `scp`, keep the
previous DLL next to it as `*.before-<date>`, then on the server:

```sh
btcpay/docker/stack.sh install-plugin
```

It copies the DLL into the BTCPay container's `Plugins/` directory and restarts BTCPay (~30 s). The
sidecar and the enclave are untouched: no pause, no `arm`. To roll back, copy the saved DLL back and
run the same command.


### How do I put a TPM in front of the signer (R9)?

You need a TPM 2.0 the signer's machine can reach as `/dev/tpmrm0`: a physical one on your own server,
or the virtual TPM of a cloud VM with Trusted Launch (on Azure this is a property of the VM, switched
on from the Azure account with `scripts/azure-enable-vtpm.sh <vm>` — one VM per run, downtime for every
tenant of that VM; the project's own node has run on its vTPM since 2026-11-18 — issue #1. Switching it on re-places the VM,
and on a different physical host the sealed state of an existing wallet will not open any more — see
["The server died…"](#the-server-died--the-disk-is-gone--the-provider-deleted-the-vm-are-the-coins-lost):
plan a new wallet and run `tpm-setup` before its `init`). The signer build must carry the
`tss` feature (its `MANIFEST` says `signerd features: sgx,tss`). If the enclave you run today predates the
counter check (builds before R9 do — the check lives inside the enclave), moving to one that has it is a **new
enclave build and therefore a new wallet**: do ["How do I move to a new enclave build?"](#how-do-i-move-to-a-new-enclave-build-a-new-mrenclave)
first, and come back here before its step 2 `up`. Then, **once, on the server**, with the sidecar not
yet running against the TPM:

```sh
sudo apt-get install -y tpm2-tools
tpm2_getcap handles-persistent; tpm2_getcap handles-nv-index      # pick three handles nobody uses
export TEE_TPM_AUTH='<a secret of yours>'                          # the password of the two TPM objects
docker run --rm --device /dev/tpmrm0 --group-add $(getent group tss | cut -d: -f3) -e SIGNERD_TPM_AUTH="$TEE_TPM_AUTH" -v ~/tee-signer-exchange:/exchange --entrypoint /usr/local/bin/signerd tee-signer/signerd:t2 tpm-setup --ak-handle 0x81000200 --nv-index 0x01800200 --chain-index 0x01800201 --no-orderly --out /exchange/tpm-setup.json
```

`tpm-setup` creates two objects inside the TPM: an attestation key (it can only sign what the TPM
itself attests — nobody can make it sign a forged counter reading) and a monotonic counter. It
**refuses** a handle that is already in use — it never evicts another program's key — so a typo cannot
hurt anything; pick another handle. Keep `tpm-setup.json`: it is the only thing that can ever remove
the two objects again (`tpm-teardown`). The password matters: without it any process on the server
could advance the counter and pause your signer — never spend anything, but pause it. `--no-orderly`
makes a plain counter; the default hybrid one saves a physical TPM's flash but jumps forward after a
power loss, which the enclave treats as "unknown state" until you re-anchor.

The third handle, `--chain-index`, is for the **chain index** (issue #63). The counter says how many times the
state was written, not which copy was written; the chain index holds a value that only the enclave's own key can
move, one step per state, so of several copies made from one state only one ever opens. `tpm-setup` only checks
that this handle is free: the signer creates the index itself at `init`, because its lock is a key the enclave
makes for that wallet. A wallet has a chain only if it was born with one — on a server whose transport names
`chain=` (the overlay below does). A wallet born without a TPM and anchored afterwards is bound to the counter
alone: its first `anchor` refuses until you add `--counter-only`, once, and the record keeps that choice.

Now start the stack with the TPM overlay, which maps `/dev/tpmrm0` into the sidecar and hands it the transport and the password:

```sh
TEE_FRAGMENT=opt-add-tee-signer-t2.custom TEE_EXTRA_FRAGMENTS="opt-save-storage-xxs;opt-add-tee-signer-tpm.custom" TEE_TPM_GID=$(getent group tss | cut -d: -f3) TEE_TPM_AUTH="$TEE_TPM_AUTH" ~/tee-signer/btcpay/docker/stack.sh gen
TEE_FRAGMENT=opt-add-tee-signer-t2.custom TEE_EXTRA_FRAGMENTS="opt-save-storage-xxs;opt-add-tee-signer-tpm.custom" TEE_TPM_GID=$(getent group tss | cut -d: -f3) TEE_TPM_AUTH="$TEE_TPM_AUTH" ~/tee-signer/btcpay/docker/stack.sh up
```

(If your handles differ from the example, add `TEE_TPM_SPEC='tss:device:/dev/tpmrm0?ak=0x…&nv=0x…'`.)

Then **you anchor** — tell the enclave which TPM and which counter value it must trust, with your
owner key, from an attested reading (the counter value never comes from the server's say-so):

```sh
# server: the key and the counter index                 → carry tpm-info.json to your machine
docker exec tee-btcpay-tee-signer-1 signerd tpm-info --state-dir /var/lib/signerd --out /exchange/tpm-info.json
# your machine: a nonce only you know                  → carry nonce.txt to the server
openssl rand -hex 32 > ~/tee-owner/exchange/nonce.txt
# server: the TPM certifies the counter over YOUR nonce → carry anchor-proof.json back
docker exec tee-btcpay-tee-signer-1 signerd tpm-certify --state-dir /var/lib/signerd --nonce-file /exchange/nonce.txt --out /exchange/anchor-proof.json
# your machine: verify the proof yourself and sign the anchor
./owner-cli --status-file ~/tee-owner/exchange/status.json --wallet-record ~/tee-owner/wallet.json --out ~/tee-owner/exchange/anchor.msg anchor --key piv:9a --tpm-info-file ~/tee-owner/exchange/tpm-info.json --proof-file ~/tee-owner/exchange/anchor-proof.json --proof-nonce-file ~/tee-owner/exchange/nonce.txt
# server
docker exec tee-btcpay-tee-signer-1 signerd submit --state-dir /var/lib/signerd --file /exchange/anchor.msg --out /exchange/anchor.result.json
```

From now on every payout and every state change carries a fresh counter proof, and a restart arms
itself when the counter agrees — no `arm` at night. When it does not agree (the counter jumped, the
state was restored from a backup, someone replaced the TPM) the signer pauses with `STATE_STALE` and
the plugin page tells you; you repeat the four anchor steps — the pause is the protection working.
One case has no anchor: a wallet born with a chain index whose index is gone — see
["The chain index is gone"](#the-chain-index-is-gone-what-now).

**From the R14 build on: the wallet is born bound to the TPM.** With the R14 enclave the TPM steps come
*before* `init`, and there is no separate anchor for a new wallet: the enclave proves the TPM at `init`
and the very first state is bound to it, so a copy of the just-initialised state can never be installed
unbound in a restarted process. Set up the TPM objects and start the stack with the TPM overlay as above,
then, before `init`:

```sh
# server: the key and the counter index                         → carry tpm-info.json to your machine
docker exec tee-btcpay-tee-signer-1 signerd tpm-info --state-dir /var/lib/signerd --out /exchange/tpm-info.json
# your machine: two nonces only you know                         → carry both to the server
openssl rand -hex 32 > ~/tee-owner/exchange/tpm-nonce.txt
openssl rand -hex 32 > ~/tee-owner/exchange/ak-nonce.txt
# server: the counter certified over YOUR nonce                  → carry anchor-proof.json back
docker exec tee-btcpay-tee-signer-1 signerd tpm-certify --state-dir /var/lib/signerd --nonce-file /exchange/tpm-nonce.txt --out /exchange/anchor-proof.json
# server (Azure vTPM): the platform's certified key vouches for YOUR attestation key → carry ak-evidence.json back
docker exec tee-btcpay-tee-signer-1 signerd tpm-certify-ak --ak-handle 0x81000200 --nv-index 0x01800200 --nonce-file /exchange/ak-nonce.txt --out /exchange/ak-evidence.json
# your machine: verify that evidence against Microsoft's root (downloaded from Microsoft, not from the server)
./owner-cli tpm-verify-ak --evidence-file ~/tee-owner/exchange/ak-evidence.json --nonce-file ~/tee-owner/exchange/ak-nonce.txt --tpm-info-file ~/tee-owner/exchange/tpm-info.json --root-file ~/tee-owner/azure-vtpm-root.crt --chain-file <intermediate.pem> [--chain-file <next.pem>] --out ~/tee-owner/exchange/ak-verdict.json
```

(Use your own handles in `tpm-certify-ak`, the ones of `TEE_TPM_SPEC`. The root is Microsoft's "Azure Virtual
TPM Root Certificate Authority 2023": download it yourself from
`https://www.microsoft.com/pkiops/certs/Azure%20Virtual%20TPM%20Root%20Certificate%20Authority%202023.crt` into
`~/tee-owner/azure-vtpm-root.crt`. Its SHA-256 is compiled into `owner-cli` (`e6c596b1…efb00e95`, verified
independently by the auditor), so a different file is refused — you type no fingerprint. **The intermediates** between
your node's certificate and that root differ from region to region and Microsoft rotates them, so the tool does not
name one: you pass whichever your node's certificate needs with `--chain-file` (repeatable). Only the root is pinned;
an intermediate is never trusted on its own — each one is checked by signature up to the pinned root, so a wrong or
missing file can only make the tool refuse (`AK_CERT_CHAIN: no issuer given for …`), never accept. Where they come
from: every certificate names the address of its issuer (the "CA Issuers" line of
`openssl x509 -inform DER -in <cert> -noout -text`; the node's own certificate is the `ak_cert_der_hex` field of
`ak-evidence.json`). Download that file from Microsoft, look at its issuer in turn, and stop when the issuer is the
root. The project's node (Azure North Europe, read 2026-12-06) needs two: "Azure Cloud Virtual TPM CA - 16" and above it
"Azure Cloud Virtual TPM CA 2025"; the repository carries both public copies —
`--chain-file owner/owner-cli/tests/data/azure-cloud-vtpm-ca-16.pem --chain-file owner/owner-cli/tests/data/azure-cloud-vtpm-ca-2025.pem`
— next to "Global Virtual TPM CA - 03" from Microsoft's Trusted Launch FAQ (`azure-vtpm-global-ca-03.pem`), which other
nodes use. On a
machine whose TPM has no certified platform key — a laptop — there is no verdict: you pass
`--tpm-provenance none` below and the record says so.)

The tool also checks what KIND of objects it pins (issue #39). The certified key must be a TPM-bound, restricted
ECDSA signing key: a key without `restricted` would sign a counter reading its holder made up (`AK_ATTRIBUTES`). The
`tpm-info` file must carry the counter index's public area, and it must describe a counter of 8 bytes under the pinned
Name: an ordinary index can be written backwards (`NV_INDEX_KIND`, `NV_INDEX_NAME`). A `tpm-info` file from a `signerd`
older than this check has no public area and is refused: run `signerd tpm-info` again with the current build. You do
nothing extra; a refusal here means the TPM objects on the server are not what `tpm-setup` creates — stop and
investigate. One rule if you ever give `anchor` your own two files (`--ak-pk-file`, `--nv-name-file`) instead of the
`tpm-info` file: that path does not see the index's public area, so the Name in your file must come from a `tpm-info`
file this tool has already accepted, never from a value copied by hand from the server.

Then `init` names the TPM — on the server with the identity, on your machine with your proof and verdict:

```sh
docker exec tee-btcpay-tee-signer-1 signerd init --state-dir /var/lib/signerd --network signet --owner-pk-file /exchange/owner.pub --recovery-pk-file /exchange/recovery.pub --tpm-info-file /exchange/tpm-info.json --out /exchange/init-response.json
./owner-cli init --network signet --owner piv:9a --recovery-pk-file ~/tee-owner/exchange/recovery.pub --out ~/tee-owner/wallet.json --response ~/tee-owner/exchange/init-response.json --expect-mrenclave <the release's MRENCLAVE> --quote ~/tee-owner/exchange/quote.json --nonce-file ~/tee-owner/exchange/nonce.txt --tpm-info-file ~/tee-owner/exchange/tpm-info.json --tpm-proof-file ~/tee-owner/exchange/anchor-proof.json --tpm-proof-nonce-file ~/tee-owner/exchange/tpm-nonce.txt --tpm-provenance ~/tee-owner/exchange/ak-verdict.json
```

`owner-cli init` refuses — and writes no record — when the attested identity card names another TPM than
the one you sent, or none (`CARD_ANCHOR_MISMATCH`: the server stripped or swapped it), or a counter lower
than your own reading (`GENESIS_COUNTER_BEHIND`: another TPM answered), or when the card binds the wallet to
the counter **alone** (`CARD_NO_CHAIN`: the server runs without `chain=`, or dropped it). On the counter alone
root can make several copies of one state sign, each within your limits; if that is what you want on this
server, repeat with `--counter-only` — the record says so and every `anchor` reminds you. With a chain the tool
prints the index's handle and the Name `signerd tpm-info` must show for it afterwards. Then install as usual; the
signerd daemon proves the counter at `install` by itself. If `init` stopped between the enclave's answer
and the counter step (a crash, a power cut), do not repair it: wipe the daemon's state directory and run
`init` again — nothing exists yet but keys you have not funded.

### The chain index is gone. What now?

The wallet does not open on this server again, and no `anchor` brings it back. The enclave gives the permission
for an index's very first step once, at `init`; a new index at the same handle starts empty and nothing will
ever write it. This is deliberate: it is what stops a copy of an old state from being walked forward on a fresh
index. Your coins are not on the server: restore the seed from the recovery blob
(["The server died…"](#the-server-died--the-disk-is-gone--the-provider-deleted-the-vm-are-the-coins-lost)), sweep
to a new wallet, and `init` a new one — on a free chain handle, or after `tpm-teardown --chain-only --chain-index 0x…`
removed the dead index. (A cleared or replaced TPM ended the wallet on that server before the chain existed too: the
attestation key goes with it. What is new is the case where only the chain index is lost.)
The command has two forms, and they remove different things:

- `signerd tpm-teardown --chain-only --chain-index 0x… --setup-file <tpm-info after init>` removes the chain
  index and nothing else. The attestation key and the counter stay, and with them the provenance check you did
  at `tpm-setup`: the next wallet is born on the same two objects.
- `signerd tpm-teardown --ak-handle 0x… --nv-index 0x… [--chain-index 0x…] --setup-file …` removes the
  attestation key and the counter, and the chain index too when it is named. After it the server needs a new
  `tpm-setup` and a new `tpm-verify-ak` before any wallet can be born bound.

Either form removes a chain index only with a `tpm-info` file taken **after**
`init` (it holds the index's Name; `tpm-setup.json` does not, the index did not exist yet) — keep one beside
`tpm-setup.json`. Root on the server could always stop your wallet by deleting its state file; deleting the
index is the same power, with the same answer.

### The signer said `STATE_STALE` seconds after my anchor. Did the TPM betray me?

No — the counter moved while your anchor was in flight. Every state the daemon writes advances the
TPM counter, and the daemon writes state on its own whenever a new block arrives (the header feed).
Your anchor pins the value the TPM certified when you asked; if a block is fed between that
`tpm-certify` and your `submit`, the counter is already one ahead when the anchor lands, and the
enclave, seeing a counter it did not expect, does the only safe thing: it pauses. Nothing is lost
and nothing was signed. This can happen only when you anchor a state that is **live** (a wallet's
first anchor, or a re-pin while payouts run). Repeat the four anchor steps: from `STATE_STALE` the
pause itself protects you — the feed is refused and writes nothing, so nothing moves the counter but
your anchor, and it lands clean. (Seen live on signet 2026-11-18. The fix that removes the window,
REQ-r9a, is in `main` since 2026-11-19 and on the signet T2 node since the same day (build `2073c234…`):
the anchor takes the counter the TPM certifies at the moment it lands, not the one you saw a minute
earlier. It is an enclave change, so a node receives it with a ceremony-signed build; on a node still on
an earlier build the repeat is the procedure.)

### After a restart with the TPM the status shows `boot_armed: false`. Is the auto-arm broken?

Not decided yet — nothing has asked. The enclave arms a new load at its **first** call after the restart that
comes with a counter proof, when that proof checks out. Four calls do: a payout sent for judgement, a block fed
to the enclave, an owner operation, and a freeze (which needs no signature). A status read is not such a call; it only reports. So on a quiet node with no
payout waiting, `boot_armed` stays `false` until the next block (minutes): read the status again after it
(`best_height` moved) and `boot_armed` is `true` with nobody touching a key. Count only a block fed **after** the
restart: a header the feed accepted seconds before it moves `best_height` too and proves nothing about the new load
(the 2026-11-25 drill read one that way and called a false alarm). If it stays `false` after a block fed in the new
load, look at the daemon's log for `STATE_STALE` or `TPM_…` — then the pause is real and the four anchor steps are
the answer.
**What a restart costs:** no payout waits for a block. A payout sent right after the restart carries its own
counter proof, and the enclave arms on that proof before it judges the payout (`judge_op` in
`enclave/rcore/src/ops.rs`; the test `r18_of_eight_siblings_one_signs` in `enclave/rcore/tests/replay.rs` judges
eight payouts, each right after a simulated restart with no block fed, and all eight are accepted). The 11 minutes
read on the project's T2 node on 2026-11-25 (restart 23:26:38Z, first block 23:37:39Z, armed at once) were the
wait of an idle node for a block, with no payout sent; an earlier version of this answer called them the cost of a
restart, which was wrong. Measured on the node so far: arming by a block. Arming by a payout is shown by the code
and that test, not yet by a payout on the node. What stays fail-closed: no signature without a fresh proof that the
counter did not roll back.

### Before I re-arm or re-anchor, the tool now shows counts and a policy, and sometimes refuses. What is it checking?

Since R12 the tool keeps, in your wallet record on your machine, three counts the enclave cannot lower without you
noticing — operations, signings and owner messages — and the policy you installed: the mandate, whether you froze the
signer, anything pending, the keys, the TPM binding. A status it reads is believed only under the enclave's own
signature (the identity key you attested at `init`); a status without it is `STATUS_UNATTESTED` and shows nothing.
Before an `arm` or an `anchor` the tool compares: a count that went down is a rolled-back state (refused unless you
repeat with `--i-have-investigated`, which is logged); with a live connection it also reads the signer's receipts,
and a status whose `seq` is below a receipt the enclave signed is refused the same way — this needs nothing from your
record, so a restored old `wallet.json` sees it too (without a tunnel the tool prints that the receipts were not
compared; the server can also keep receipts back, so their silence proves nothing); a policy that differs from your record is printed in capitals
with its direction ("you froze the signer, the enclave is NOT frozen"; "you installed X, the enclave holds Y") and
the tool refuses to build the message over it. Your own operations are expected: a tightening you signed, a loosening
going pending and activating, a cancel, an unfreeze, a rotation — the tool recorded them when you signed them, so
give every command the record (`--wallet-record wallet.json`, or `OWNER_WALLET=wallet.json` once in the shell): an
operation signed without it is not recorded as yours and comes back as a difference to accept. A freeze is accepted
on sight (it only ever restricts). If, after looking, the enclave's policy is the one you want,
repeat with `--accept-policy <the digest the tool printed> --i-have-investigated`; both digests are logged. The
enclave checks the same thing: your signed override carries the policy you expect and the counts you saw, and a blob
that holds a different policy is refused `ARM_POLICY_MISMATCH` whatever the host told you, a blob that remembers fewer
operations `ARM_OPS_BEHIND`. Before R12 the check compared signings only, so a tightening or a freeze could be
reverted through an override without a word (the finding of 1 December 2026, `THREAT-MODEL.md §5`).

### What changed for me with the re-audit of 2 December 2026 (R13)?

The auditor's full re-audit of the code as deployed found two Critical, two High, one Medium and six Low findings
([`THREAT-MODEL.md §5`](THREAT-MODEL.md), [issue #33](https://github.com/postcryptum-research/tee-signer/issues/33));
the fixes are one round, R13 (`audit/REQ-r13-reaudit-*.md`). What you see:

- **`init` checks the keys.** The enclave's signed identity card now carries the owner key and the recovery key it
  bound. The tool compares both with the keys *it* sent before anything is written to your record; a difference is
  `CARD_KEYS_MISMATCH` and nothing is recorded. Before R13 a hostile server could hand the enclave its own recovery key
  and re-encrypt the recovery blob to yours, and you would not have seen it.
- **`recovery-verify` checks the key.** The recovery key you present must be the one in the attested card
  (`RECOVERY_KEY_MISMATCH` otherwise) — refused before the blob is decrypted. The card is the **birth** binding: it
  names the keys the enclave was initialised with. If you later rotate the owner key, the card still names the first
  owner and the attested status names the current one — that is expected, not an attack sign; the recovery key never
  rotates, so the card's is the one for the wallet's life.
- **A status is believed only as attested bytes.** With a wallet record the tool decodes the enclave's signed status
  (`attested_hex` in the daemon's answer) and shows only that; what the daemon wrote next to it is ignored, except
  under `host_unattested` (the enclave type, the TPM transport, a persist error — host facts, labeled as such). A status
  with a bad or missing attestation, or a daemon that says `initialised: false` over your recorded wallet, is
  `STATUS_UNATTESTED`, shows nothing, and does not touch your record. Before R13 the signature covered a part of the
  status, and the displayed mandate and freeze flag were read unverified.
- **The monitor freezes on an operation count that went down.** `OPS_REGRESSION` is an alarm (one `POST /v1/freeze`,
  exit code 2), like a seq regression; before R13 it was journaled and nothing else.
- **The enclave refuses more.** `STATE_ROLLBACK`: a blob older than one this enclave load already sealed — the operation count, not only the signings, so a freeze or a tightening counts — or, from the build with REQ-r23 on, any blob other than the one this load sealed last (a state another start of the enclave sealed, or the wallet's state after another wallet was created in the same load). The signer then needs a restart, and a wallet without a TPM your approval of it. `INSTALL_AFTER_ANCHOR`: the server tried to install
  the kept keys-only blob in a process that has worked on your anchored wallet. `TRUSTED_INDEX`: an inconsistency between
  classification and mandate, refused rather than paid at a default cap. On an honest server you never see the second
  and the third; if you do, the server is not honest — freeze, investigate.
- **Your wallet is new.** The identity card changed format (v2); a wallet created on an earlier build does not match.
  The R13 build is a new measurement and therefore a new wallet (["How do I move to a new enclave
  build?"](#how-do-i-move-to-a-new-enclave-build-a-new-mrenclave)); the project's own T2 wallet `0e3949aa` is unfunded
  and is re-created at the migration.
- **One thing stays, stated.** A fresh server process has no memory of a lineage: root can restart and install the kept
  keys-only blob into a new, unanchored wallet state. On the production (PAUSE) build that state signs nothing until you
  `arm` it (on `v0.1.0` and the build of 2026-12-27 root can get past this too, #166), and the tool refuses that `arm` on three distinct regressions —
  operations, the TPM binding, the policy —
  unless you override explicitly (and logs that you did). The counter proof at install time that closes this
  mechanically is the next round (R14).

### The signer answers `PERSIST_FAILED` (503) to every payout, and `/healthz` says `persist failed`. What happened?

The daemon could not write its state file after the enclave changed the state — a full or read-only disk,
a broken state directory, a permissions change on the volume. Since 2026-11-25 that is not a log line
but a stop: the daemon remembers the failure (`persist_error` in `/v1/status`, 503 on `/healthz`) and
**refuses to sign** until a state write succeeds again. The reason is the one the enclave exists for: a
freeze or a disarm the host could not keep would otherwise be undone by the next signature over the old
state, and the TPM counter cannot catch that (the increment never happened). Everything that can repair
the situation stays available: status and receipts are readable, the header feed keeps trying, owner
messages and `freeze` are accepted — each of them writes state, and the first write that succeeds clears
the failure and signing resumes by itself. What you do: fix the disk or the state directory
(`/var/lib/signerd` in the container), then wait for the next block or read the status again; if
`persist_error` is gone, you are back. Nothing was lost: the enclave's own state moved on only inside the
load that could not persist it, and a restart comes up from the last state that was written.

### The signer answers `STATE_INVALID` to everything. What happened?

The state file opened — the seal's tag verified — but the policy inside it fails its own bounds. That cannot
happen through the signer: every bound is checked when the owner installs or updates a policy, and the seal
keeps the bytes as written. So either the state file on disk was damaged or replaced by something that is not
what the enclave wrote, or you are on a test build without the seal's protection. Since R11 the enclave refuses
such a state at the door, before it reads a single bound and before it consumes a TPM counter proof — nothing
signs, nothing is charged, the counter does not move. What you do: stop the daemon, restore the last state
file the daemon wrote (the one the TPM counter expects — a different one pauses with `STATE_STALE`, which the
four anchor steps resolve), start it again. If the file was not touched by anyone, tell the auditor: that is
not a state the signer can produce.

### Why does the enclave have two keys?

The wallet key holds the money, so the only thing it ever signs is a Bitcoin transaction the
mandate has judged — a money key is never asked to sign anything else (the same reason you do
not sign chat messages with a cold-wallet key). The enclave's second, small key — its stamp —
signs the identity card at init, which is what binds "this xpub" to "this enclave" and what
`attest` checks on T2. It also signs a receipt for every signature; receipts are an audit and
development artifact, not a defense the product claims. Both keys are born inside the enclave
and never leave it.

### The server died / the disk is gone / the provider deleted the VM. Are the coins lost?

No — as long as you still have a copy of `wallet.json`. The seed exists in two places: inside the enclave, and
in the **recovery blob** encrypted at init to your recovery key; after setup it is in `wallet.json` and nowhere else (setup 1,
step 4). (A cloud VM that comes back on a **different physical host** — after
`az vm deallocate`/`start`, a Trusted Launch conversion, provider maintenance — is the same case even
though the disk is intact: SGX seals to the CPU, so the signer answers `STATE_UNSEALABLE` and the
enclave's copy of the seed is gone.) Decrypt the blob on an offline machine (`recovery-verify` checks it
without printing; `--print-mnemonic` prints, with a warning and a typed confirmation) and restore
the 24 words into any BIP84 wallet; then sweep to a **new** enclave wallet, and treat the old
one as retired. A new enclave is always a new wallet: by design there is no way to put an old
seed into a new enclave. The whole table of what can be lost and what follows is
[`CONTINUITY.md`](CONTINUITY.md); the drills that have actually been executed are listed there
too (restore has; enclave-loss and owner-loss on a live wallet have not).

### I lost the owner key (the YubiKey, the laptop with the TPM). And the recovery key?

**Owner key lost:** signing inside the mandate continues; what stops is mandate changes.
`recover --recovery-key recovery.key --new-owner <locator>` hands the owner role to a new key
**at once** (the recovery key is the stronger factor). **Recovery key lost while the enclave
lives:** the coins are safe but the backstop is gone — `rotate-owner` cannot change the recovery
key, so initialise a new wallet with a new recovery key and sweep to it under the mandate. **Both
lost:** the coins are gone. That is the two-of-two the design rests on; hence two media, two places.

### Can I change a keyfile's passphrase?

Yes, for a key kept as a file (the recovery key, or an owner key file); a TPM or YubiKey key has a PIN of its
device instead. The command writes the **same key** into a **new file** under a new passphrase and leaves the old
file as it is:

```sh
./owner-cli key-passphrase --key /media/USB1/recovery.key --out /media/USB3/recovery.key --hint "password manager, entry tee-recovery"
./owner-cli recovery-verify --wallet ~/tee-owner/wallet.json --recovery-key /media/USB3/recovery.key   # the new file opens the blob
```

It asks the current passphrase, then the new one twice, opens the new file with the new passphrase and compares
its public key with the old file's. Nothing changes for the wallet or the signer: the key is the same, so no new
wallet is needed. What the command cannot do is take the old passphrase out of the world: **every old copy still
opens with the old passphrase.** The order matters, because the last step leaves no way back: make every new
copy you mean to keep (run the command once per copy, or copy the new file), unmount each drive, plug it in again
and run `recovery-verify` on the copy there, and only then destroy the old media; deleting a file from a flash
drive does not erase it. The command flushes the new file to the drive before it says it is done, but a check
made while the drive is still mounted can be answered from the computer's memory, which is why the drive is
plugged in again first. If the new passphrase you type is the old one, the command still writes the file and says
that the passphrase is the same as before. The old hint is not carried over, because it described the
old passphrase. If someone else may already hold an old copy, a new passphrase does not help: that needs a new
wallet ([CONTINUITY.md](CONTINUITY.md)).

### I forget passphrases. Can a key carry a hint?

Yes — a hint that says **where** the passphrase is kept, never **what** it is or what it looks like.
"Password manager, entry tee-recovery" or "envelope in the safe" helps only you; "4 digits", "same as
the PIN" or "my usual pattern" helps whoever steals the file just as much: the hint is plain text inside
the file, and the file's protection (scrypt + AES) assumes the thief has nothing to narrow the search —
a four-digit space is an hour. That is the trade: a thief with the file gains whatever the hint gives
away; you lose everything if you forget. The tools refuse only a hint that contains the passphrase
itself; how descriptive the rest is, is your call — this project's owner weighs forgetting as the more
real loss and writes hints accordingly. The hint is shown before every prompt. (It is not
tamper-protected: someone who can edit the file can only confuse you with it, not learn anything.)

```sh
./owner-cli keygen --out /media/USB1/recovery.key --role recovery --hint "password manager, entry tee-recovery"   # at creation (without --hint, keygen asks for one; Enter = none)
./owner-cli key-hint --key /media/USB1/recovery.key --set "envelope in the safe"   # later: asks the passphrase once, checks the hint against it
./owner-cli key-hint --key /media/USB1/recovery.key                                # show;  --clear removes it
./owner-cli --wallet-record ~/tee-owner/wallet.json key-hint --pin --set "the PIN is in the password manager, entry tee-yubikey"   # the YubiKey PIN hint lives in the wallet record
```

The ceremony key is an OpenSSL PEM file; its hint is a `Hint:` text line before the `-----BEGIN`
(OpenSSL skips leading text) that `scripts/ceremony-sign.sh` prints before the passphrase prompt. Set it
with the script, which asks the passphrase once, applies the same checks and verifies the key is unchanged:

```sh
scripts/ceremony-key-hint.sh --set "password manager, entry tee-ceremony"   # once; plain `scripts/ceremony-key-hint.sh` shows it, --clear removes it
```

### Which owner devices work, and which should I use?

Today, through TPM_sign's `hw-signer`: a **Linux TPM 2.0** (`tpm:<handle>`; the key is created
inside the TPM under a passphrase, never exportable; the laptop is the operator machine) and a
**YubiKey 5 PIV** slot (`piv:<slot>`; generated on the device, PIN + touch per signature, the slot
attested to Yubico's root before it can become the owner). The **encrypted keyfile**
(scrypt + AES-GCM) is the permitted floor, only ever off the box. Secure Enclave, Windows TPM,
TROPIC01 and a phone owner app exist in TPM_sign and are later rounds here.

Which to use: a YubiKey for anything that holds value — the touch is physical presence per
signature, and a compromised laptop cannot sign without you. A TPM key is bound to the laptop
and sealed only by its passphrase (not to the boot state, labeled): malware with your rights on
that laptop could use it while plugged in — bounded, as always, by the timelock and the recovery
key. The owner key is never a theft-capable key by itself: it signs no transaction. With vouchers on
in a version 2 mandate it does sign payments, and together with access to the server it pays up to the
voucher cap per window at once — for such a mandate keep it on a YubiKey.

### What does root on the server see? What is the real difference between T1 and T2?

Start from today. A BTCPay hot wallet's seed sits in NBXplorer's database; the BTCPay and
NBXplorer processes run as an ordinary service user, **not root**, and read it freely. So today
the seed is readable by that user, by anyone who logs in as BTCPay admin, by any plugin — and, of
course, by root.

**T1** (SGX1 without FLC) — the project's build-and-test tier, not for money — moves the seed into the enclave. The BTCPay user, the admin, the plugin,
the container cannot read it any more — that is the attack that happened, closed. What T1 does
**not** change is root: on this hardware the enclave can only run in debug mode, and root can
read a debug enclave's memory through the SGX debug interface, as it could read the seed before.
Root gains nothing new; everyone below root loses their access. If your threat is "someone got
into my BTCPay", T1 is the answer on hardware you already rent. If your threat includes your
hosting provider or a root compromise of the server, T1 is not enough and is not sold as such —
that is T2.

**T2** (FLC + DCAP): non-debug launch, memory encrypted and inaccessible to root, identity
attested. Root can still delete files, stop the daemon, withhold headers — refusals and pauses —
and replay an old sealed state, which repeats a window's payouts (scenario 3 of "What can an
attacker still steal?"). Never a signature outside the mandate's shape; the hot wallet's balance
is the exposure.

`status` says which one you have (`tier: T1-debug` / `T2-release`); nothing can mistake one for
the other, and the identity card carries the tier too.

### Does it run on mainnet? Lightning? PayJoin?

**Mainnet:** not yet — signet only; mainnet needs explicit owner sign-off and the deployment
items above. **Lightning:** out of scope; this is the on-chain hot wallet. **PayJoin:** not in
v1 — the enclave refuses foreign inputs (`rules.payjoin = none`), and BTCPay's PayJoin receiver is
off on a cold wallet; the mandate already has the `inflow-only` rule for a later round through an
upstream signer interface. P2TR (`m/86'`) and PSBT v2 are later rounds too.

### How long does a signature take, and what does it cost?

Signing is two ecalls — judge (classify, charge, seal) and sign (classify again, sign) — and with the usual
mandate it takes a few hundredths of a second: 0.03 s per signing on the project's T2 node (Azure DCsv3, measured
2026-11-25 with an empty trusted list; `deploy/README.md`). What makes it slow is **your own trusted list**:
every `descriptor` entry costs `2 × gap` key derivations per classification (both branches, every index up to
`gap`), and a signing classifies twice. At the bounds — 64 descriptor entries × `gap` 1000, 128 000 derivations
per scan — a signing took 12.2 s with 2 outputs and 18.1 s with 500 outputs on that same node, and the daemon answered
nothing else meanwhile (one enclave thread, one request at a time — a `status` asked during such a signing waited
17.8 s). Larger transactions cost more — the upper figure is a 500-output transaction; the trusted-list size is the
dominant lever, the transaction's output count the secondary one. The plugin waits up to 60 s for a signature, so at
the bounds about three queued signings fit. `owner-cli policy-build` / `policy-show` / `policy-sign` print the cost of
the list in hand (derivations per classification, share of the cap, the implied seconds per signing) before you sign
anything, so you never discover it in production. Size the list to what you need: an `address` entry costs nothing, a descriptor costs its `gap`; a 20-address sweep list with
`gap` 20 is invisible. There is no per-signature fee of any kind. The hardware is the cost: a T1 box is cheap bare
metal you likely already rent; T2 is an Azure DCsv3 VM or FLC-capable bare metal.

### Is it audited?

Every round — the design, the core, the enclave shell, the plugin, T2, the owner-key backends,
the monitor — has an `IMPL-PASS` from an internal AI auditor working from written requests
([`audit/`](audit/)), with conditions tracked to discharge in
[`audit/CONDITIONS.md`](audit/CONDITIONS.md). Each check ships with the negative vectors that
prove it refuses. It is **not** a professional audit, and the rounds are not infallible: the auditor's full re-audit of `main` on
2026-12-02 found two Critical findings in code earlier rounds had passed (`THREAT-MODEL.md §5`, the R13 entry above) —
read "internal AI auditor" as exactly that. Every enclave build deployed since
2026-11-19 was also rebuilt by the auditor on an unrelated machine, with the same measurement as
the published one ([`REPRODUCIBLE-BUILD.md`](REPRODUCIBLE-BUILD.md)). The bigger the amount, the
more review it deserves. And no audit replaces the limits: a small unlisted budget per window, tight trusted
destinations, the owner key on a device with a button, the recovery key cold and backed up.
Those bounds hold even if a bug slips through.
