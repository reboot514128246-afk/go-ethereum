package rlp

import (
	"runtime"
	"testing"
)

func TestRawListItemsOOM(t *testing.T) {
	// Create a large RLP list of empty lists (0xC0).
	// Each 0xC0 is 1 byte and represents one element.
	numElements := 10 * 1000 * 1000 // 10 million elements

	header := []byte{0xFA, 0x98, 0x96, 0x80}
	input := make([]byte, len(header) + numElements)
	copy(input, header)
	for i := len(header); i < len(input); i++ {
		input[i] = 0xC0
	}

	type LargeStruct [8]uint64 // 64 bytes

	var rl RawList[LargeStruct]
	err := DecodeBytes(input, &rl)
	if err != nil {
		t.Fatalf("DecodeBytes failed: %v", err)
	}

	t.Logf("RawList length: %d", rl.Len())

	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)

	// In the vulnerable version, this allocates 10M * 64 bytes = 640 MB.
	// In the fixed version, it uses a small initial capacity.
	items, err := rl.Items()
	if err != nil {
		t.Logf("Items failed (expected): %v", err)
	}

	runtime.ReadMemStats(&m2)
	allocated := int64(m2.HeapAlloc-m1.HeapAlloc)/1024/1024
	t.Logf("Allocated: %d MB", allocated)

	if allocated > 100 {
		t.Errorf("Massive memory allocation detected: %d MB", allocated)
	}

	_ = items
}
