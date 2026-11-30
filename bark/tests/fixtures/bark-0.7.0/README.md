# Patched Bark 0.7.0 upgrade fixtures

Produced on 2026-10-30 by the **actual old patched source**, frozen from Keychat
`6f35cd6fb345e115f3207483ad415acac54b8db3`, Bark baseline
`6188e2d809f193716b2e571274179f069d9c19ca`. These are disposable synthetic wallets;
no user wallet was opened. Never regenerate them using 0.8 serializers.

`wallet.sqlite` and the three MessagePack round records were produced before the
vendor replacement by a temporary `produce_bark_070_upgrade_fixture` test in the
existing persistence test suite (1 passed). They use the existing board VTXO test
vector, synthetic seed `[7; 64]`, SQLCipher passphrase
`pw:disposable-bark-070-upgrade`, mailbox cursor 42, movement ID 1, schedule 100,
explicit waiting/submitted/possible-forfeit proofs, pending Lightning 1000+10 sat
and Bitcoin Send 10000+1200 sat checkpoints. The three round records deliberately
reuse one input to compactly freeze serialization shapes; they are tested as
persistence evidence, not as a spendable wallet or valid concurrent operations.

`lost-refresh.sqlite` and `lost-refresh-response.proto` were produced by
`produce_070_lost_rpc_upgrade_fixture` in the preserved old
`round/recovery/tests.rs` harness (1 passed). Only manifest paths were changed to
locate the unchanged SQLCipher/BDK/libkeychat dependencies. Synthetic seed
`[7;64]`, passphrase `pw:disposable-refresh-recovery`, one 19000-sat input,
18995-sat approved outputs and 5-sat fee. A real disposable local RPC accepted
exactly one submission then lost its response. The DB contains the original
movement and input lock, no saved round. The recorded accepted protobuf reply
allows the 0.8 production recovery owner to resume that exact operation without
submitting again, including an offline reopen first.

Source/producer scratch: `/private/tmp/keychat-bark-upgrade-review/` during the
execution. The first producer source was temporary; the frozen serializers,
constructors and assertions are those of the baseline commit above. Production
0.8 tests only copy/read these files and never rewrite them.

SHA256 values at capture:

- `bitcoin-send.json`: `191bfe1ffdbdadb46f743c5330577e44e49271b0b93f9ce21c5dca226e8dec33`
- `lightning.json`: `5b8cf802995ce4cd42ccbfd50f5797fe429910336ac37d962d758bac77e94a5a`
- `lost-refresh-response.proto`: `41a1dbb67201800570a73c362d77e3c43b2d9742c3c7c210c4cbb3acd2d2cebb`
- `lost-refresh.sqlite`: `215c86c54babc1842ae75982bfc9b34a977d213ec656840112f9507de0a7fcdc`
- `possible-forfeit.msgpack`: `3dac60e60778cca4bb8abac3a1e0a6016c69f30b4463b64dde5d6564a29326af`
- `submitted.msgpack`: `eeb75ac5690113b60cb3419184465a9a1036b5a6d5a77a6f731af89de4df46ae`
- `waiting.msgpack`: `50e3119dbbe12ec142d03ea7f4c7c6b4ad34d41d8128f8d1207c5dfe357850b4`
- `wallet.sqlite`: `f6e702f98199f6d6412e96cfb10dbe565a9331c543825bdea4141cd672a8e444`
