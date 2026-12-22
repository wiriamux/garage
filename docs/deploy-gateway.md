# Running a Garage gateway next to your firewall or reverse proxy

A **gateway node** is a Garage node that stores no data. It joins the cluster,
knows the layout, and does the coordinator's work for S3 clients: it routes each
request to the storage nodes, writes erasure coded shards, rebuilds a block
from the shards that answer, and checks the whole-block hash. A client, a
firewall or a load balancer only has to speak plain S3 to it.

A firewall cannot be the coordinator itself (it does not speak the RPC
protocol of the cluster), but a gateway node can run as a container on the
firewall's host or next to it, and the firewall forwards S3 traffic to it.

## What the gateway holds, and what that means for security

A gateway holds the cluster's `rpc_secret`. Whoever has it can join the
cluster as a node and read or change anything. So:

- run the gateway container as an unprivileged user, read-only root file
  system, no capabilities, with only its own metadata directory writable;
- expose **only the S3 port** (3900) to the clients; bind the admin API
  (3903) to localhost or leave it off;
- allow the RPC port (3901) only between the gateway and the storage nodes
  (firewall rule in both directions), never from the client side;
- keep `rpc_secret` in a secret store or a file with mode 0400, not in an
  environment variable or an image;
- run **two** gateways, so that one can be restarted or lost without
  interrupting clients, and put them behind the firewall's health-checked
  pool; a gateway keeps no state a restart would lose;
- give each gateway its own zone name only if you want it counted in the
  zone redundancy (usually not: a gateway has no capacity, so it takes no
  part in placement).

## 1. Configure the node

`/etc/garage.toml` on the gateway (the values to change are marked):

```toml
metadata_dir = "/var/lib/garage/meta"
data_dir     = "/var/lib/garage/data"   # unused by a gateway, must exist
db_engine    = "sqlite"
replication_factor = 3                  # the same as the storage nodes
consistency_mode   = "consistent"       # the same as the storage nodes

rpc_bind_addr   = "[::]:3901"
rpc_public_addr = "GATEWAY_ADDRESS:3901"        # CHANGE
rpc_secret_file = "/run/secrets/garage_rpc_secret"

[s3_api]
s3_region     = "garage"                # the same as the storage nodes
api_bind_addr = "[::]:3900"
root_domain   = ".s3.example.org"       # CHANGE
```

`replication_factor` and `consistency_mode` must match the storage nodes
exactly. Nodes which announce a different value are refused by the cluster.

## 2. Container

```yaml
services:
  garage-gateway:
    image: YOUR_GARAGE_IMAGE            # a build of this repository
    user: "10001:10001"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp"]
    volumes:
      - ./garage.toml:/etc/garage.toml:ro
      - ./rpc_secret:/run/secrets/garage_rpc_secret:ro
      - gateway-meta:/var/lib/garage
    ports:
      - "3900:3900"                     # S3, to the firewall only
    # 3901 (RPC) is published only on the interface that faces the cluster
volumes:
  gateway-meta:
```

## 3. Join the cluster as a gateway

On any node, connect the gateway and give it a **gateway** role (no capacity):

```bash
garage node connect GATEWAY_NODE_ID@GATEWAY_ADDRESS:3901
garage layout assign -g -z gateway GATEWAY_NODE_ID
garage layout show
garage layout apply --version NEXT_VERSION
```

Check that every node, gateways included, announces the formats the cluster
needs (`garage status`); erasure coded buckets are refused while a node is
too old to read them.

## 4. Point clients (or the firewall) at it

- Clients use `https://s3.example.org` with the region `garage`. Terminate
  TLS at the firewall, forward to the gateways on 3900, and keep the
  `Host` header and the request path unchanged: the signature covers them.
- Health check: `GET /health` on the **admin** port, or a TCP check on 3900.
- Do not cache or rewrite request bodies: S3 signatures cover them.

## 5. Erasure coded buckets

The shape of the layout and the bucket policy are set on any node, and every
gateway follows:

```bash
garage layout config --erasure-coding 4+2
garage layout apply --version NEXT_VERSION
garage bucket set-storage BUCKET --storage-policy erasure:4+2,65536
```

A gateway does the encoding and decoding, so give it CPU (a few cores for
several hundred MB/s) and enough memory for a block plus its shards per
request in flight (`block_ram_buffer_max`).

## What to watch

| What | Where |
|------|-------|
| shards missing at the last repair pass | metric `block_ec_shards_missing` (storage nodes) |
| writes acknowledged below full protection | metric `block_ec_degraded_writes` |
| shards rebuilt | metric `block_ec_shards_rebuilt` |
| gateway reachable by all storage nodes | `garage status` on any node |

## Limits you should know

- A storage node that is away makes writes to an erasure coded bucket fail,
  unless `ec_degraded_ack = true` is set on the storage nodes and the shape
  has two or more parity shards (see `docs/CODE_INCOMPLETE.md`).
- Erasure coded blocks are compressed like replicated ones, when that makes them smaller and the data is not encrypted.
- This guide has not been exercised on a real firewall; the gateway role and
  the erasure coding behind it are tested on loopback clusters
  (`src/garage/tests/s3/ec.rs`).
