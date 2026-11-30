# Patched Bark 0.8.0 funded upgrade fixture

Created on 2026-11-23 from the patched Bark 0.8.0 source in Keychat
`8dddfb2377c1a758a961621b173cc75a29b13b6d`, upstream Bark
`959a489ff4934b181783b41c7d3ee68d85b95cbf`. The producer was an offline Rust
library test added to a temporary `git archive` of that revision. It used the
old SQLCipher, Bark wallet and BDK APIs and synthetic regtest inputs.

`wallet.sqlite` was frozen after the producer reopened and verified schema 43,
compared the known funding amounts, signed a key-spend transaction using the
stored Bitcoin UTXO, and closed all handles. It contains two spendable Ark
VTXOs totaling 50,000 sats, a 24,000-sat VTXO locked to a pending offboard,
and a 28,000-sat board VTXO still awaiting registration. Bitcoin has two
confirmed unspent outputs totaling 104,000 sats, one of which is locked for
62,000 sats. The third original Bitcoin UTXO funded the board. The board
checkpoint stores the finalized funding PSBT and the original movement and
confirmation threshold. The wallet key, seed, and server key are disposable
fixture values in the test or its existing dependencies.

`baseline.json` was captured by reopening with the 0.8.0 reader. It records
the original balance breakdown, wallet identity and public keys, VTXO amounts
and locks, Ark movements, the pending actions, and the original Bitcoin
transactions and unspent outputs. The upgrade test only opens a temporary copy
and compares the snapshot after migration and again after reopening the
same database. It verifies a BIP341 key-spend signature for the original
unlocked Bitcoin output after the second open.

The old test `produce_bark_080_upgrade_fixture` passed with
`cargo test --offline --locked --manifest-path rust/patches/bark/Cargo.toml -p bark-wallet --lib --no-default-features --features rand,sqlite-bundled,onchain-bdk,native,tls-webpki-roots produce_bark_080_upgrade_fixture`.

SHA-256 at capture

- `wallet.sqlite` `d7105fa8e7f6ea81fd13034b79cbd4075997d1ebd203f2a93084e0e23f6b0009`
- `baseline.json` `71f8ed7cb5f61ca9af61c6ac6cb5a5d43a918043f3e15dd03e262336a4fc783f`
