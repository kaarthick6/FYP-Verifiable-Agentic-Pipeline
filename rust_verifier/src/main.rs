use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;

type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize, Serialize, Clone)]
struct StepRecord {
    step: u64,
    h_prev: String,
    tool_name: String,
    args: serde_json::Value,
    observation: serde_json::Value,
    seq: u64,
    timestamp: f64,
    payload_hash: String,
    signature_hmac: String,
    forbidden_count: u64,
    cumulative_spend: f64,
    within_cap: u8,
    h_next: String,
}

#[derive(Deserialize)]
struct TrajectoryBundle {
    policy_id: String,
    forbidden_tools: Vec<String>,
    spend_cap: f64,
    num_steps: usize,
    h0: String,
    #[serde(alias = "hT")]
    h_t: String,
    merkle_root: String,
    signing_key_hex: String,
    steps: Vec<StepRecord>,
    leaf_payloads: Vec<String>,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn hash_pair(left: &str, right: &str) -> String {
    sha256_hex(&format!("NODE:{left}:{right}"))
}

fn compute_merkle_root(raw_leaves: &[String]) -> String {
    let mut level: Vec<String> = raw_leaves
        .iter()
        .map(|l| sha256_hex(&format!("LEAF:{l}")))
        .collect();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = level.last().unwrap().clone();
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(hash_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0].clone()
}

/// Folding-style (IVC) running accumulator over step digests.
/// Swap `fold_acc` with a `nova-snark` / `sonobe` `StepCircuit` for full R1CS folding.
fn fold_instance(acc_digest: &str, step_digest: &str) -> String {
    sha256_hex(&format!("FOLD:{acc_digest}:{step_digest}"))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let path = args.get(1).expect("Usage: trajectory_folding_verifier <bundle.json>");
    let raw = fs::read_to_string(path).expect("Failed to read bundle JSON");
    let bundle: TrajectoryBundle = serde_json::from_str(&raw).expect("Invalid JSON");

    let key = hex::decode(&bundle.signing_key_hex).expect("Invalid signing key hex");
    let mut h_curr = bundle.h0.clone();
    let mut folded_acc = sha256_hex(&format!("IVC_INIT:{}:{}", bundle.policy_id, bundle.h0));
    let mut forbidden_acc: u64 = 0;
    let mut spend_acc: f64 = 0.0;
    let mut ok = true;

    for s in &bundle.steps {
        if s.h_prev != h_curr {
            ok = false;
        }

        // Canonical payload check matching Python's sort_keys=True, separators=(',', ':')
        let mut map = BTreeMap::new();
        map.insert("args", s.args.clone());
        map.insert("observation", s.observation.clone());
        map.insert("seq", serde_json::json!(s.seq));
        map.insert("timestamp", serde_json::json!(s.timestamp));
        map.insert("tool_name", serde_json::json!(s.tool_name));
        let canonical = serde_json::to_string(&map).unwrap();
        let expected_payload_hash = sha256_hex(&canonical);

        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(format!("{}|{}|{}", s.seq, s.timestamp, expected_payload_hash).as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());

        if expected_payload_hash != s.payload_hash || expected_sig != s.signature_hmac {
            ok = false;
        }

        if bundle.forbidden_tools.iter().any(|f| f == &s.tool_name) {
            forbidden_acc += 1;
        }
        if s.tool_name == "approve_payment" || s.tool_name == "wire_transfer" {
            spend_acc += s.args.get("amount").and_then(|v| v.as_f64()).unwrap_or(0.0);
        }

        let step_digest = sha256_hex(&format!(
            "{}:{}:{}:{}:{}",
            s.step, s.h_prev, s.h_next, s.payload_hash, forbidden_acc
        ));
        folded_acc = fold_instance(&folded_acc, &step_digest);
        h_curr = s.h_next.clone();
    }

    let computed_root = compute_merkle_root(&bundle.leaf_payloads);
    let root_ok = computed_root == bundle.merkle_root;
    let final_ok = h_curr == bundle.h_t;
    let policy_ok = forbidden_acc == 0 && spend_acc <= bundle.spend_cap;

    println!(
        "steps={} chain_final_ok={} merkle_ok={} policy_ok={} forbidden_acc={} spend_acc={:.2} folded_acc={}",
        bundle.num_steps,
        ok && final_ok,
        root_ok,
        policy_ok,
        forbidden_acc,
        spend_acc,
        &folded_acc[..16]
    );
    if !(ok && final_ok && root_ok && policy_ok) {
        std::process::exit(1);
    }
}