# `nc_zlib`

Pure-Nomancry FFI bindings to system `libz` (`zlib.h`) using scoped `FFI("z")` capabilities.

## API

- `version() -> str`, returns `zlibVersion()`
- `crc32_str(data: str) -> i64`, computes standard CRC-32 checksum
- `adler32_str(data: str) -> i64`, computes standard Adler-32 checksum
- `compressBound(source_len: c_ulong) -> c_ulong`, upper bound for compressed buffer size
- Status/level constants: `Z_OK()`, `Z_STREAM_END()`, `Z_BEST_COMPRESSION()`, `Z_DEFAULT_COMPRESSION()`

## Capabilities

Requires scoped `[policy] allow = ["FFI(\"z\")"]` and `allow_ffi = ["z"]` (system `libz` / `zlib.h`).

## Tests

```sh
NC_CC_LINK_FLAGS="-lz" nc test packages/nc_zlib/src/test_nc_zlib.nc
```
