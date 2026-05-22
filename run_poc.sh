#!/bin/bash
# To demonstrate the bug, revert the fix in rlp/raw.go
go test -v ./rlp -run TestRawListItemsOOM
