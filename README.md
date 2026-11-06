# Seth

**Highly experimental: Seth is a work in progress, is not usable, and its APIs and layout will change.**

Seth is a Rust EVM-only Sei client. It aims to provide an independent client implementation for Sei. Seth is implemented from the `sei-protocol/specs` protocol specification rather than from `sei-chain`. The protocol specification's vectors are Seth's conformance tests. Seth targets the Giga node protocol: Autobahn consensus, EVM-only execution, and the FlatKV lattice state commitment.
