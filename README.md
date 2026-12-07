# Vantyx contracts

[![test](https://github.com/vantyx-dev/vantyx-contracts/actions/workflows/test.yml/badge.svg)](https://github.com/vantyx-dev/vantyx-contracts/actions/workflows/test.yml)

The on-chain half of [Vantyx](https://vantyxvault.com): an offline, post-quantum vault on Robinhood Chain, with AI
agents that can only spend what the vault allows. This repository is the contracts and their tests. The desktop app,
the companion and the Rust core are in a private repository that [token holders can read](https://vantyxvault.com/holders/).

| File | What it is |
|---|---|
| [`src/VantyxVault.sol`](src/VantyxVault.sol) | One vault per user. No ECDSA key controls it: every owner action is authorised by a proof made on the offline machine, in one of three modes (below). Agents spend within scoped allowances; a guardian can only evacuate everything to an address the owner fixed. |
| [`src/VantyxMLDSA65.sol`](src/VantyxMLDSA65.sol) | ML-DSA-65 (FIPS 204) signature verification on chain, and a public record binding precomputed key data to a public key, checked on chain in 7 parts. |
| [`src/mldsa/Shake.sol`](src/mldsa/Shake.sol) | SHAKE128 / SHAKE256 (FIPS 202) in Yul, for the verifier. |
| [`src/VantyxPlans.sol`](src/VantyxPlans.sol) | Plan payments in USDG. No owner, fixed prices and treasury. |

## How an owner action is authorised

Every action is hashed as
`keccak256(abi.encode(keccak256("VantyxAction(v1)"), chainid, vault, nonce, kind, keccak256(data)))`,
so a proof works once, for one vault, on one network. The owner picks the mode:

- **Fast**: a hash chain; an approved relayer commits `keccak(actionHash, link)`, anyone reveals the link a block later.
- **Strict**: a Winternitz one-time signature (w = 16, 67 chains) under a Merkle root, verified in full by `execute`.
- **NIST**: the vault's ML-DSA-65 signature over the action hash, verified in full by `executeDsa` through
  `VantyxMLDSA65` (about 5.4M gas). A vault accepts only key data that `VantyxMLDSA65.bind` has checked against the
  public key whose hash is the vault's identity.

## Deployed, source-verified

| Contract | Address |
|---|---|
| VantyxMLDSA65, every network (CREATE2 deployer `0x4e59…956C`, salt 0) | [`0xC1680509D97f5BAc8e00b6C67391FF95334f0530`](https://repo.sourcify.dev/4663/0xC1680509D97f5BAc8e00b6C67391FF95334f0530) |
| VantyxVault, NIST-mode demo, Robinhood Chain | [`0x65d57c9134602600c3fe43a07b451cfb367441bf`](https://repo.sourcify.dev/4663/0x65d57c9134602600c3fe43a07b451cfb367441bf), [a transfer whose ML-DSA-65 signature it verified](https://explorer.mainnet.chain.robinhood.com/tx/0xe805bee56ff6a72d02263c0818ad8310bee9c10c6cfe8f4e647d4c7bfb62b576) |
| VantyxVault, demo vaults on Robinhood Chain, Ethereum, Base, Arbitrum, OP Mainnet, BNB Chain, Polygon | [listed on the site](https://vantyxvault.com/#check-offline) |

`VantyxMLDSA65` has no constructor arguments, so its address follows from its bytecode alone: building this
repository and computing the CREATE2 address gives `0xC1680509…0530` again:

```bash
forge build
cast create2 --deployer 0x4e59b44847b379578588920cA78FbF26c0B4956C --salt 0x0000000000000000000000000000000000000000000000000000000000000000 \
  --init-code-hash $(jq -r .bytecode.object out/VantyxMLDSA65.sol/VantyxMLDSA65.json | cast keccak)
```

[CI](.github/workflows/test.yml) runs the tests and this check on every push.

The demo
vaults were deployed before the security review fixes in `VantyxVault` (see below); their verified source is on
Sourcify. Vaults deployed with `vantyx-cli` 0.4.0 or later use the code here.

You can also have the deployed verifier check a signature made in your browser:
[vantyxvault.com/try](https://vantyxvault.com/try/) (step 4).

## Tests

```bash
forge test -vv
```

31 tests, including fuzz tests: an agent never spends past its daily or total cap; nothing runs without the owner's
proof (wrong preimages, random one-time and ML-DSA signatures, direct calls); a caller can't burn a proof by sending
too little gas; tampered signatures, changed action data, replays and another key's data are all refused in NIST mode.

Every key and signature in the tests was made by the Rust signer the Vantyx app uses. In the private repository the
tests call it directly; here they replay its saved answers from [`test/vectors`](test/vectors), each keyed by the
exact command (see `_ffi` in `test/VantyxVault.t.sol`). The seeds are test-only.

## Security

Not externally audited. An internal review by the team (not an audit), its findings and fixes:
[vantyxvault.com/proof/review.txt](https://vantyxvault.com/proof/review.txt). How each release is tested:
[vantyxvault.com/proof/tests.txt](https://vantyxvault.com/proof/tests.txt). Keep only small amounts in a vault until
there is an external audit.

## License

MIT. `lib/forge-std` is Foundry's standard library under its own licenses.
