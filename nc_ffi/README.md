# `nc_ffi`: Core C ABI Helpers

Pure-Nomancry libc FFI wrapper using first-class `extern "C"` declarations gated by `FFI("c")`.

## API

### Extern libc bindings (`uses [FFI("c")]`)

- `strlen(s: c_str) -> c_size`
- `strcmp(a: c_str, b: c_str) -> c_int`
- `malloc(size: c_size) -> MutPtr[c_void]`
- `calloc(nmemb: c_size, size: c_size) -> MutPtr[c_void]`
- `free(p: MutPtr[c_void])`
- `memcpy(dst: MutPtr[c_void], src: Ptr[c_void], n: c_size) -> MutPtr[c_void]`
- `memset(dst: MutPtr[c_void], val: c_int, n: c_size) -> MutPtr[c_void]`

### Safe helpers

- `c_strlen(s: str) -> i64`: converts an Nomancry `str` via `cstr_from_str` and returns its C string length.
- `c_streq(a: str, b: str) -> bool`: compares two strings via libc `strcmp`.

## Capabilities

- `FFI("c")` (and `FFI("dl")` permitted in `nc.toml`)

## Verification

```sh
nc test --manifest packages/nc_ffi/nc.toml packages/nc_ffi/src/test_nc_ffi.nc
```
