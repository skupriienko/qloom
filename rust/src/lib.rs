#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Pure-Rust FIPS 180-4 SHA-256 digest returned as 64 lowercase hex characters.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = H_INIT;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// Computes `(knot, sha256_hex)` over canonical body text.
pub fn compute_seal_hex(body: &str, prefix: &str) -> (String, String) {
    let digest = sha256_hex(body.as_bytes());
    let knot = format!("{prefix}-{}", &digest[..12]);
    (knot, digest)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveNodeSpec {
    pub node_id: String,
    pub lifecycle: String,
    pub deps: Vec<String>,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictSpec {
    pub kind: &'static str,
    pub left_id: String,
    pub right_id: String,
    pub overlapping_paths: Vec<String>,
}

fn is_active_lifecycle(lifecycle: &str) -> bool {
    lifecycle == "pending" || lifecycle == "active"
}

pub fn pair_bernstein_hazards(n1: &WaveNodeSpec, n2: &WaveNodeSpec) -> Vec<ConflictSpec> {
    let ww: Vec<String> = n1.writes.intersection(&n2.writes).cloned().collect();
    let rw: Vec<String> = n1.reads.intersection(&n2.writes).cloned().collect();
    let wr: Vec<String> = n1.writes.intersection(&n2.reads).cloned().collect();

    let mut out = Vec::new();
    if !ww.is_empty() {
        out.push(ConflictSpec {
            kind: "WRITE_WRITE_HAZARD",
            left_id: n1.node_id.clone(),
            right_id: n2.node_id.clone(),
            overlapping_paths: ww,
        });
    }
    if !rw.is_empty() {
        out.push(ConflictSpec {
            kind: "READ_WRITE_HAZARD",
            left_id: n1.node_id.clone(),
            right_id: n2.node_id.clone(),
            overlapping_paths: rw,
        });
    }
    if !wr.is_empty() {
        out.push(ConflictSpec {
            kind: "WRITE_READ_HAZARD",
            left_id: n1.node_id.clone(),
            right_id: n2.node_id.clone(),
            overlapping_paths: wr,
        });
    }
    out
}

fn nodes_conflict_in_wave(n1: &WaveNodeSpec, n2: &WaveNodeSpec, mode: &str) -> bool {
    if mode != "share" {
        return false;
    }
    if !is_active_lifecycle(&n1.lifecycle) || !is_active_lifecycle(&n2.lifecycle) {
        return false;
    }
    !pair_bernstein_hazards(n1, n2).is_empty()
}

/// Schedules nodes into dependency- and Bernstein-safe parallel waves.
pub fn plan_waves(nodes: &[WaveNodeSpec], mode: &str) -> Result<Vec<Vec<String>>, String> {
    let mut pending: BTreeMap<String, WaveNodeSpec> = BTreeMap::new();
    for node in nodes {
        pending.insert(node.node_id.clone(), node.clone());
    }
    let mut completed: BTreeSet<String> = BTreeSet::new();
    let mut waves: Vec<Vec<String>> = Vec::new();

    while !pending.is_empty() {
        let ready: Vec<String> = pending
            .iter()
            .filter(|(_, node)| node.deps.iter().all(|d| completed.contains(d)))
            .map(|(id, _)| id.clone())
            .collect();

        if ready.is_empty() {
            let blocked: Vec<String> = pending.keys().cloned().collect();
            return Err(format!(
                "Cycle or missing dependency blocks @weave nodes: {blocked:?}"
            ));
        }

        let mut wave: Vec<String> = Vec::new();
        for nid in ready {
            let cand = &pending[&nid];
            let has_conflict = wave
                .iter()
                .any(|w| nodes_conflict_in_wave(cand, &pending[w], mode));
            if !has_conflict {
                wave.push(nid);
            }
        }

        for nid in &wave {
            completed.insert(nid.clone());
            pending.remove(nid);
        }
        waves.push(wave);
    }

    Ok(waves)
}

fn parse_csv_set(raw: &str) -> BTreeSet<String> {
    raw.split('\x1d')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_csv_vec(raw: &str) -> Vec<String> {
    raw.split('\x1d')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_node_record(rec: &str) -> Result<WaveNodeSpec, String> {
    let parts: Vec<&str> = rec.split('\x1f').collect();
    if parts.len() != 5 {
        return Err(format!("Expected 5 node fields, got {}", parts.len()));
    }
    Ok(WaveNodeSpec {
        node_id: parts[0].to_string(),
        lifecycle: parts[1].to_string(),
        deps: parse_csv_vec(parts[2]),
        reads: parse_csv_set(parts[3]),
        writes: parse_csv_set(parts[4]),
    })
}

/// Handles a single length-prefixed UTF-8 worker request.
pub fn handle_request(req: &str) -> String {
    let records: Vec<&str> = req.split('\x1e').collect();
    let op = records.first().copied().unwrap_or("");
    match op {
        "PING" => format!("OK\x1f{}", env!("CARGO_PKG_VERSION")),
        "SEAL" => {
            if records.len() < 3 {
                return "ERR\x1fSEAL requires prefix and body".to_string();
            }
            let prefix = records[1];
            let body = records[2..].join("\x1e");
            let (knot, digest) = compute_seal_hex(&body, prefix);
            format!("OK\x1f{knot}\x1f{digest}")
        }
        "WAVES" => {
            if records.len() < 2 {
                return "ERR\x1fWAVES requires mode".to_string();
            }
            let mode = records[1];
            let mut nodes = Vec::with_capacity(records.len().saturating_sub(2));
            for rec in &records[2..] {
                if rec.is_empty() {
                    continue;
                }
                match parse_node_record(rec) {
                    Ok(n) => nodes.push(n),
                    Err(e) => return format!("ERR\x1f{e}"),
                }
            }
            match plan_waves(&nodes, mode) {
                Ok(waves) => {
                    let encoded: Vec<String> = waves.into_iter().map(|w| w.join("\x1f")).collect();
                    if encoded.is_empty() {
                        "OK".to_string()
                    } else {
                        format!("OK\x1e{}", encoded.join("\x1e"))
                    }
                }
                Err(e) => format!("ERR\x1f{e}"),
            }
        }
        other => format!("ERR\x1fUnknown operation: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_compute_seal_hex_prefixes() {
        let (knot_v2, hex_v2) = compute_seal_hex("hello", "qloom");
        assert_eq!(knot_v2, format!("qloom-{}", &hex_v2[..12]));
        let (knot_v1, hex_v1) = compute_seal_hex("hello", "quipu");
        assert_eq!(knot_v1, format!("quipu-{}", &hex_v1[..12]));
        assert_eq!(hex_v1, hex_v2);
    }

    #[test]
    fn test_plan_waves_bernstein_split_in_share_mode() {
        let nodes = vec![
            WaveNodeSpec {
                node_id: "n_plan".to_string(),
                lifecycle: "done".to_string(),
                deps: vec![],
                reads: BTreeSet::from(["spec.md".to_string()]),
                writes: BTreeSet::new(),
            },
            WaveNodeSpec {
                node_id: "n_a".to_string(),
                lifecycle: "pending".to_string(),
                deps: vec!["n_plan".to_string()],
                reads: BTreeSet::new(),
                writes: BTreeSet::from(["shared.py".to_string()]),
            },
            WaveNodeSpec {
                node_id: "n_b".to_string(),
                lifecycle: "active".to_string(),
                deps: vec!["n_plan".to_string()],
                reads: BTreeSet::from(["shared.py".to_string()]),
                writes: BTreeSet::new(),
            },
            WaveNodeSpec {
                node_id: "n_c".to_string(),
                lifecycle: "pending".to_string(),
                deps: vec!["n_plan".to_string()],
                reads: BTreeSet::new(),
                writes: BTreeSet::from(["other.py".to_string()]),
            },
        ];
        let waves = plan_waves(&nodes, "share").expect("valid DAG");
        assert_eq!(
            waves,
            vec![
                vec!["n_plan".to_string()],
                vec!["n_a".to_string(), "n_c".to_string()],
                vec!["n_b".to_string()],
            ]
        );
    }

    #[test]
    fn test_plan_waves_detects_cycle() {
        let nodes = vec![
            WaveNodeSpec {
                node_id: "a".to_string(),
                lifecycle: "pending".to_string(),
                deps: vec!["b".to_string()],
                reads: BTreeSet::new(),
                writes: BTreeSet::new(),
            },
            WaveNodeSpec {
                node_id: "b".to_string(),
                lifecycle: "pending".to_string(),
                deps: vec!["a".to_string()],
                reads: BTreeSet::new(),
                writes: BTreeSet::new(),
            },
        ];
        let err = plan_waves(&nodes, "share").expect_err("cycle must fail");
        assert!(err.contains("Cycle or missing dependency"));
    }

    #[test]
    fn test_worker_handle_request_roundtrip() {
        assert_eq!(
            handle_request("PING"),
            format!("OK\x1f{}", env!("CARGO_PKG_VERSION"))
        );
        let seal_resp = handle_request("SEAL\x1eqloom\x1eabc");
        assert!(seal_resp.starts_with("OK\x1fqloom-ba7816bf8f01\x1fba7816bf8f01cfea"));
        let wave_resp = handle_request("WAVES\x1eshare\x1en1\x1fpending\x1f\x1f\x1fa.py");
        assert_eq!(wave_resp, "OK\x1en1");
        let err_resp = handle_request("NOOP");
        assert!(err_resp.starts_with("ERR\x1f"));
    }
}
