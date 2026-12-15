# hotrusty2 — HotStuff-2 consensus layer

A Rust implementation of the HotStuff-2 consensus protocol.

Block IDs, vote digests, proposal signatures, view-timeout signatures and
aggregated quorum certificates are deterministic. Compatibility is pinned down
by `tests/golden_vectors.rs`, whose fixtures capture the expected bytes of every
digest and signature.

```
Cargo.toml
golden_vectors.json      # pinned digest and signature fixtures
src/
  lib.rs                 # crate root, module map, compatibility notes
  constants.rs           # system-parameter subset
  error.rs               # BlockChainError
  crypto.rs              # SHA-256 hashing, addresses, BLS12-381, Base64, node ids
  json.rs                # JSON rendering + ISO-8601 timestamps
  configuration.rs       # BlockChainConfiguration
  consensus.rs           # HotrustyConsensusLayer (orchestrator)
  rpc_client.rs          # BlockChainRpc + Transport (HTTP fan-out)
  environment.rs         # NodeEnvironment / ValidatorSet
  testing.rs             # in-memory environment + capture transport
  data/
    mod.rs               # data-model re-exports
    block_header.rs      # BlockHeader (block-id hashing)
    block_proposal.rs    # BlockProposal
    quorum_certificate.rs# QuorumCertificate (BLS aggregation)
    vote.rs              # Vote
    view_timeout.rs      # ViewTimeout
    results.rs           # BlockProposalResult, NodeState, NodeInitResult, ViewIndexPage
    routing_entry.rs     # RoutingTableEntry
    validation.rs        # DataType / DataValidationErrorType
    validator.rs         # proposal/vote/QC validators + ancestor checker
  node.rs                # AbstractNode, LeaderNode, ReplicaNode, Request
  state_machine.rs       # BlockProposalStateMachine (explicit transition table)
  validator.rs           # leader selectors, validator-set plumbing
  view.rs                # View (timers) + PaceMaker
  rpc/
    block_finder.rs      # BlockFinder / BlockFinderByView / ViewIndexEntry
    view_index_reader.rs # ViewIndexReader / ViewIndexReaderOnFile
tests/
  golden_vectors.rs      # byte-exact digest and signature fixtures
  consensus_flow.rs      # single-node propose → vote → QC → commit
  multi_node.rs          # 3-validator handshake over an in-memory bus
```

## Building and testing

```sh
cargo build --release
cargo test          # 28 tests: 14 unit + 14 integration
```

The crate depends only on well-known crates: `sha2`, `blst`,
`serde`/`serde_json`, `base64`, `time`, `tokio`, `reqwest`, `rand`, `hex`,
`async-trait`, `log`.

## How to use it

The layer is composed explicitly. Implement [`environment::NodeEnvironment`]
(your node's identity, keys, folders and quorum parameters) and
[`environment::ValidatorSet`] (the current validators), supply a
[`rpc_client::BlockChainRpc`], then create and start the layer:

```rust
use std::sync::Arc;
use hotrusty2::{HotrustyConsensusLayer, BlockChainRpc};

let rpc = BlockChainRpc::http(env.node_id())?;
let layer = HotrustyConsensusLayer::new(env, validator_set, rpc)?;
layer.bind_self().await;          // wires the async callback graph
let init = layer.start().await?;  // bootstraps genesis or loads state
```

Inbound messages map onto these callbacks:

| Rust                                   | Purpose                              |
|----------------------------------------|--------------------------------------|
| `on_new_proposal(proposal)`            | a block proposal from the leader     |
| `on_vote(vote)`                        | a vote from a replica                |
| `on_qc(qc)`                            | a quorum certificate                 |
| `on_view_timeout(vt)`                  | a new-view (view timeout) message    |
| `propose_new_block(payload)`           | propose a new block (leader only)    |

`tests/consensus_flow.rs` and `tests/multi_node.rs` are runnable examples of the
full lifecycle.

## Encoding details

JSON layout rules:

* properties sorted alphabetically; map entries ordered by key;
* a `"type"` discriminator written first;
* `long` view numbers rendered as decimal **strings** (no zero padding);
* `Instant` rendered as ISO-8601 (0/3/6/9 fractional digits);
* `null` members preserved.

Because a block ID is `sha256(viewJson)` (the full 64-character lower-case hex
SHA-256 digest), any deviation in that JSON changes every downstream hash. The
golden tests pin this down exactly.

### BLS signatures

Votes, proposals and view timeouts are signed with BLS12-381 (`min_pk`: public
keys in G1, 48 bytes; signatures in G2, 96 bytes) using the standard
`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` domain separation tag.

Because every collected vote signs the same vote digest, the QC's aggregated
signature is the sum of the individual G2 signature points, verifying under the
sum of the voters' G1 public keys. See `crypto.rs` for the implementation.

## License

MIT — see [LICENSE](LICENSE).
# hotrusty-2
