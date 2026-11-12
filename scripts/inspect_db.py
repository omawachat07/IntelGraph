import sqlite3

conn = sqlite3.connect("data/intelgraph.db")
conn.row_factory = sqlite3.Row
inds = conn.execute("SELECT * FROM indicators").fetchall()
print(f"Total indicators: {len(inds)}")
for r in inds:
    d = dict(r)
    val = d["normalized_value"]
    itype = d["type"]
    synth = d.get("is_synthetic")
    pub = d.get("is_public")
    owner = d.get("owner_id")
    prov = d.get("provider_id")
    print(f"{itype:8} | {val:45} | synth={synth} | pub={pub} | owner={owner} | prov={prov}")

print("\n--- Sources ---")
sources = conn.execute("SELECT * FROM sources").fetchall()
for s in sources:
    print(dict(s))

print("\n--- Observations Sources count ---")
obs_sources = conn.execute(
    "SELECT source_name, is_synthetic, is_public, COUNT(*) as c FROM observations GROUP BY source_name, is_synthetic, is_public"
).fetchall()
for o in obs_sources:
    print(dict(o))

print("\n--- Relationships ---")
rels = conn.execute("SELECT * FROM relationships").fetchall()
print(f"Total relationships: {len(rels)}")
for r in rels:
    d = dict(r)
    print(
        f"rel: {d.get('relationship_type')} | synth={d.get('is_synthetic')} | pub={d.get('is_public')} | owner={d.get('owner_id')}"
    )
