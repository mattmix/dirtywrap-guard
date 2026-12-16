//! Verifies the embedded eBPF object parses with the same loader the agent
//! uses (`aya_obj`), i.e. program/map sections and BTF map definitions are
//! what the agent expects. Pure user space; no root required.

use aya::include_bytes_aligned;

const OBJ: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/dirtywrap-guard-ebpf"));

#[test]
fn embedded_object_has_expected_program_and_maps() {
    if OBJ.is_empty() {
        eprintln!("skipping: eBPF object not built (see README build step 1)");
        return;
    }
    let obj = aya_obj::Object::parse(OBJ).expect("parse embedded eBPF object");

    let mut progs: Vec<&String> = obj.programs.keys().collect();
    progs.sort();
    assert!(
        obj.programs.contains_key("block_ktls"),
        "expected a 'block_ktls' program, found {progs:?}"
    );

    for map in ["CONFIG", "CGROUP_ALLOW", "UID_ALLOW", "STATS", "EVENTS"] {
        assert!(obj.maps.contains_key(map), "missing map {map}");
    }
}
