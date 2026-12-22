+++
title = "Extensions to the S3 API"
weight = 41
+++

This page describes APIs and bucket settings that are specific to this fork and
have no equivalent in Amazon S3. Digests in requests may be written in
hexadecimal or in base64.

## Additional checksums

`x-amz-checksum-sha256` and the other S3 checksum headers work as in Amazon S3.
In addition, `x-amz-checksum-blake3` is accepted and returned. The bucket
setting `defaultChecksumAlgos` lists algorithms that are computed and stored for
every upload, whether or not the client sends them.

## Finding and linking existing content

These require the bucket setting `hashIndexAlgos` to contain `SHA1`, `SHA256` or
`BLAKE3`. Objects written after the setting was enabled are indexed. For older
ones, run `garage repair --all-nodes --yes hash-index`: it indexes the digests
already stored with each object, without reading content, so an object uploaded
without a checksum of an indexed algorithm stays unindexed. "Not found" therefore
does not prove that the content is absent.

All of them require **read** permission on the bucket, because they reveal or
give access to existing content. The requests that create objects also require
write permission.

### Probe one digest

```
HEAD /{bucket}?checksum-algo={sha1|sha256|blake3}&checksum={hex}&size={bytes}
```

`200` with the stored checksum headers if a live object matches, `404` if not.

### Probe many digests

```
POST /{bucket}?hash-probe

{"items": [{"algo": "blake3", "digest": "...", "size": 1234}]}
```

The response holds one `{"present": bool, "checksums": {...}}` per item, in
order.

### Link one object

A `PutObject` with an empty body creates the object from existing content:

| Header | Meaning |
|---|---|
| `x-amz-link-checksum-blake3`, `-sha256` or `-sha1` | Digest of the content (exactly one) |
| `x-amz-link-size` | Its size in bytes (required) |
| `x-amz-link-verify-blake3`, `-sha256` | Further digest that must also match. Required when linking by SHA-1 |

`If-Match` and `If-None-Match` apply as for any write.

### Link many objects

```
POST /{bucket}?hash-link

{"items": [{"target_key": "copy.bin", "algo": "blake3", "digest": "...", "size": 1234}]}
```

Each item may also carry `verify_blake3`, `verify_sha256`, `headers` (metadata
headers of the new object, instead of those of the source), `if_match` and
`if_none_match`. `If-Match` and `If-None-Match` headers on the request itself are
rejected.

Each result has a `status`: `linked` (with `etag`, `version_id` and
`checksums`), `missing`, `precondition_failed` or `error` (with `error`). Items
succeed or fail independently.

A batch request holds at most 2048 items and 1 MiB.

## Extent manifests

A `PutObject` with the header `x-amz-extent-manifest: true` creates an object
from ranges of other objects of the same bucket, without transferring data:

```json
[
  {"source_key": "a.bin", "offset": 0, "length": 1048576},
  {"source_key": "b.bin", "offset": 0, "length": 4096}
]
```

It requires read and write permission. Sources encrypted with SSE-C are not
supported, and neither is encrypting the result. A manifest holds at most 10000
extents and 1 MiB, and the result at most 5 TiB. A checksum header, if present,
is verified against the content of the new object, which is then read in full.
So it is when the bucket has `hashIndexAlgos` or `defaultChecksumAlgos` set.

## Conditional writes

`If-Match` and `If-None-Match` are honoured on writes. They are only atomic on a
single storage node with `replication_factor = 1`; see
[`allow_non_atomic_conditional_writes`](@/documentation/reference-manual/configuration.md#s3_api_allow_non_atomic_conditional_writes).

## Bucket settings

| Setting (admin API `UpdateBucket`) | CLI (`garage bucket set-storage`) | Meaning |
|---|---|---|
| `defaultChecksumAlgos` | `--default-checksum-algos` | Checksums computed for every upload |
| `hashIndexAlgos` | `--hash-index-algos` | Digests under which content can be found |
| `compressionLevel` | `--compression` | `default` (node setting), `none`, or a zstd level from -99 to 22 |
| `chunkingMode` | `--chunking` | `fixed` blocks, or content-defined chunking (`fastcdc:MIN,AVG,MAX` sizes in bytes, from 1 KiB to 16 MiB) |
| `casDedupOverwrite` | `--cas-dedup-overwrite` | Skip sending blocks the storage nodes already hold when content is overwritten by itself |

With content-defined chunking, a block shared between two buckets keeps the
compression it was first stored with.

## Upgrading

Stored formats and the RPC version differ from upstream Garage: stop the whole
cluster to upgrade, and do not downgrade.
