# Federation

A knowledge well owns its records and decides what it shares. Wells can publish
selected records to a parent, read approved records from peers, or link records
that describe the same subject. Sharing is **closed by default**.

## Edges between wells

| Edge | When to use it | What it permits |
| --- | --- | --- |
| Membership | Put a project or workspace under a company that summarizes its work. | The child declares `scope.parent` and the kinds it opens in `federation.publishes`. The parent can list child directories in `federation.children`. An enrollment authorizes the release. |
| Enrollment | Send a defined set of records from a child to a particular parent. | A signed enrollment selects kinds, individual records or label rules, and specifies the audience, optional expiry and clearance ceiling. It authorizes an upward release. |
| Peer | Connect independently governed wells for navigation. | Each well lists its peers in `scope.peers`. Reading a peer's records requires a separate approval. |
| Approved read | Answer a question from an individual record held by another well. | The consuming host registers the source and maps the caller's identity. The source checks its own read policy and requires an unexpired approval for that record revision and consuming audience. |
| Record link | Relate records that live in different wells. | A reviewed `same_as` means both identifiers refer to the same entity. Use `facet_of` for a local perspective on a shared subject. Use `aligns_with` while the relationship remains tentative. These links carry no read grant. |

Navigation records an edge back to an already visited well in `cycleLinks`.
This is an output of a traversal, and it describes the cycles encountered from
that request's starting well. Peers and membership can form cycles. Ownership
cycles are rejected when the catalog is loaded.

## Topologies

The JSON examples are fragments for initialized wells. Merge them into each
well's [configuration](../configuration.md). Identifiers and domains are examples.

### Single well

Start here when one well holds the records and serves its own readers.

```json title="client.config.json"
{
  "scope": {"level": "project", "id": "checkout", "parent": null, "peers": []},
  "federation": {"publishes": [], "withholds": [], "children": [], "enrollments": []}
}
```

### Parent and children

Use this shape when a company collects decisions from projects. The child
selects what goes up and signs its enrollment with its host key. The parent
pins the child's public key independently.

```json title="Child client.config.json before signing"
{
  "scope": {"level": "project", "id": "checkout", "parent": "company:example", "peers": []},
  "federation": {
    "publishes": ["decision"],
    "withholds": [],
    "enrollments": [{
      "parent": "company:example",
      "publishes": {"kinds": ["decision"], "records": [], "rules": []},
      "audience": ["owner@example.test"],
      "expires": null,
      "withdrawn": false,
      "ceiling": "internal"
    }]
  }
}
```

```json title="Parent client.config.json"
{
  "scope": {"level": "company", "id": "example", "parent": null, "peers": []},
  "federation": {"children": ["../checkout"]}
}
```

The directory example supports local aggregation. For a separated deployment,
the parent can import the child's signed feed.

### Peer mesh

Declare the other wells on each participant. Add approved reads separately
where a well needs to answer from a peer's records.

```json title="Checkout client.config.json"
{
  "scope": {
    "level": "project", "id": "checkout", "parent": null,
    "peers": ["project:search", "project:billing"]
  }
}
```

### Company with topic and personal wells

A company can connect a topic workspace and a person's well while each well
keeps its own records. A topic is a subject type and can use workspace scope.
Give the personal host approved reads for the specific company records it needs.

```json title="Company client.config.json"
{"scope": {"level": "company", "id": "example", "parent": null,
           "peers": ["workspace:retrieval", "person:alex"]}}
```

```json title="Topic client.config.json"
{"scope": {"level": "workspace", "id": "retrieval", "parent": "company:example",
           "peers": ["person:alex"]},
 "subject": {"type": "topic"}}
```

```json title="Personal client.config.json"
{"scope": {"level": "person", "id": "alex", "parent": null,
           "peers": ["company:example", "workspace:retrieval"]}}
```

### One well replicated across clusters

Use a replica when another cluster needs a projection of the same well. The
home well remains the sole writer. The replica pins a content-hashed revision
and the home well's signing keys. Apply signed revisions in sequence. A replica
filtered for a cluster ceiling is rebuilt from a later pinned revision.

```python title="Replica inputs in an engine deployment"
from revision_bundle import import_bundle, project_replica

replica = project_replica("company:example", pinned_nodes, pinned_revision, sequence=0)
replica = import_bundle(replica, next_signed_bundle, keys=pinned_home_keys)
```

Supply the canonical node snapshot and its expected digest, followed by the
next signed bundle and the pinned keys for the home well. This example uses
the engine replica API. Hosted routing, replica promotion and write forwarding
remain operator concerns.

### Relayed or air-gapped

Use a sealed publication feed when two wells exchange files through a relay or
removable media. The child exports for a signed enrollment. The parent verifies
the feed with the child's pinned public key, then reviews the intake before
it enters canon.

```bash title="Child exports a sealed single-page feed"
python3 scripts/publication-feed.py --parent company:example \
  --key host.pem --key-id host-1 --output page1.json
```

```bash title="Parent verifies and converts the feed"
python3 scripts/publication-feed-import.py page1.json \
  --parent company:example --enrollment enrollment.json \
  --trust child-keys.json --state feed-state.json --output envelope.json
```

For a paged feed, carry every page and pass them in order. The import checks the
seal, audience, enrollment and sequence. These commands require an engine
installation that includes the publication feed tools.

## What crosses the boundary

A publication carries the selected records, their permitted properties,
provenance, markings, and eligible links. A feed identifies its source revision
and inventories the released record digests. A delta includes changed records
and identifies withdrawals so the parent can reconcile its copy. See
[interchange and export](interchange.md).

The child checks its declared publication kinds and the parent's signed
enrollment before making the package. Explicit withholds, access restrictions,
and withdrawals take precedence. The signed clearance ceiling controls which
marked properties cross. In increasing order the ceilings are `public`,
`internal`, `confidential`, and `client-restricted`. Without a verified signed
ceiling, the release is limited to `public`. An `internal` enrollment, for
example, can carry public and internal properties of eligible records.
Confidential properties stay at the source.

The built manifest reports the well's declared publication policy. The actual
package is the result of applying that policy, the enrollment, and the
clearance filter for the chosen parent.
