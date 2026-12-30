# Design principles

- Make state transitions explicit. Keep decisions in the core and leave filesystem, network, and other effects to adapters.
- Prefer APIs that make the safe path obvious over APIs that require every caller to remember an invariant.
- Make failure and recovery part of the design. A caller should know what happened, what is still safe, and what it can retry.
