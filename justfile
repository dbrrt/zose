# Run tests optimized (ReleaseSafe keeps overflow/UB/bounds checks) — ~14x faster than Debug for crypto
test:
    zig build test -Doptimize=ReleaseSafe --summary all

# Run tests in Debug mode (slower, but with full debug info for crashes)
test-debug:
    zig build test --summary all
