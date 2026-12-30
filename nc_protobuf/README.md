# `nc_protobuf`

Pure zero-capability Protobuf (proto3) wire codec implemented in Nomancry.

## API

- Varint, ZigZag (`sint64`), `bool`, `fixed32`, `fixed64`, `bytes`, `string`, and nested submessage encoding/decoding
- Packed repeated varints and unknown field skipping (`skip_field`)
- Tag validation (rejects `<= 0`, reserved `19000..19999`, and invalid wire types)
- Hex round-trip helpers and proto3 schema descriptor renderer

## Capabilities

Zero-capability pure package (`allow = []`, all public functions `uses []`). Denies `Proc`, `Net.Http`, `Net.Https`, `Net.Listen`, `FS.Read`, `FS.Write`, `FFI`, and `Env`.

## Tests

```sh
nc test --no-manifest packages/nc_protobuf/test_protobuf.nc
```
