# MIG-02 CPU leaf salts checkpoint

`flashprove_prover::coins::generate_leaf_salts` draws the complete physical leaf salt inventory from the operating-system random source through the locked `getrandom` dependency. It validates the tree before allocation or drawing, and propagates entropy errors without returning a partial inventory. Each physical leaf receives a separate salt, including leaves that share a short mask position.

The caller passes the returned inventory to the existing `commit_oracle` function alongside its coefficient rows and tails. Neither the caller-supplied oracle constructors nor the opening wire format changed.

This milestone covers leaf salting only. The upstream private coin system also generates field-valued masks and tails and manages its session keys, contexts, and draw ledger. Those components remain open. Rust obtains leaf salts directly from the OS in this milestone.

## Evidence

- A mixed base/cubic oracle used fresh OS salts. Its opening passed the Rust verifier, and the two opened leaves that share one mask position carried separate salts.
- An injected entropy failure after a partial fill returned an error. An invalid salt length was rejected before asking for entropy.
- A deterministic test independently matched the pinned C++ leaf-salt layout, root, and serialized opening using the existing [CPU oracle vector](MIG-02-CPU-ORACLE-COMMITMENT.md). This compares the layout and wire format. OS random draws are independent across executions.

From this checkout, run `cargo test --release --locked --offline -p flashprove-prover`. The CPU oracle vector can be regenerated with the commands in the linked checkpoint.
