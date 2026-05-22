# [CRITICAL] Memory Amplification Vulnerability in RLP Decoding

## Vulnerable Code
`rlp/raw.go:105` — `RawList.Items()`

## Root Cause
The `RawList.Items()` method pre-allocates a slice of type `[]T` using `make([]T, r.Len())`. The length `n` is obtained from `rlp.CountValues()`, which counts the number of RLP elements in the list. Since an RLP element can be as small as 1 byte (e.g., `0x80` for an empty string or `0xC0` for an empty list), an attacker can provide a 10MB message containing 10 million 1-byte elements.

If `T` is a large struct (e.g., `BlockBody` is 72 bytes), `make([]T, 10_000_000)` will attempt to allocate ~720MB of memory. This represents a ~72x memory amplification relative to the input size. Since the allocation happens before any validation of the elements, a single malformed message can cause a Geth node to exhaust its memory and crash (OOM).

## Attack Path
1. Attacker connects to a Geth node as a P2P peer.
2. Attacker sends a malformed `TrieNodesMsg` (snap protocol) or `BlockBodiesMsg` (eth protocol).
3. The message contains a 10MB RLP list consisting of 10 million `0x80` or `0xC0` bytes.
4. The Geth protocol handler receives the message and calls `msg.Decode()`, which succeeds for `RawList` types (as they delay element decoding).
5. The handler then calls `res.Nodes.Items()` or `res.List.Items()`.
6. `RawList.Items()` calls `make([]T, 10_000_000)`, triggering a massive memory allocation.
7. Result: The node crashes due to Out-of-Memory.

## PoC
The PoC uses a standalone test case that simulates a 10MB malicious RLP input and demonstrates the resulting massive allocation.

```bash
./run_poc.sh
# Expected output:
# === RUN   TestRawListItemsOOM
#     oom_test.go:28: RawList length: 10000000
#     oom_test.go:41: Items failed (expected): rlp: input list has too few elements for rlp.LargeStruct
#     oom_test.go:46: Allocated: 640 MB (if fix is reverted)
# --- PASS: TestRawListItemsOOM (0.21s)
```

## Impact
Critical. An unauthenticated remote attacker can crash any Geth node on the network by sending a single 10MB P2P message. This affects both the `eth` and `snap` protocols. With multiple peers, an attacker can trigger multiple simultaneous large allocations, easily overcoming available system memory.

## Fix
The fix caps the initial capacity of the allocated slice in `RawList.Items()` to a sane limit (e.g., 1024) and uses `append` to grow the slice as elements are successfully decoded. This ensures that memory is only allocated as needed and prevents amplification attacks.

```go
func (r *RawList[T]) Items() ([]T, error) {
	n := r.Len()
	initialCap := n
	if initialCap > 1024 {
		initialCap = 1024
	}
	items := make([]T, 0, initialCap)
	it := r.ContentIterator()
	for it.Next() {
		var item T
		if err := DecodeBytes(it.Value(), &item); err != nil {
			return items, err
		}
		items = append(items, item)
	}
	return items, nil
}
```

## Status
CONFIRMED
