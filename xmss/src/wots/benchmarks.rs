use std::hint::black_box;
use std::time::Duration;

use criterion::Criterion;
use digest::Output;
use wots::Scheme;
use wots::rfc8391::Sha256 as Replacement;

use crate::hash_address::{
    XMSS_ADDR_TYPE_LTREE, XMSS_ADDR_TYPE_OTS, set_layer_addr, set_ltree_addr, set_ots_addr,
    set_tree_addr, set_type,
};
use crate::traits::{Parameterization, XmssParams, XmssSha2_10_256};
use crate::xmss_commons::gen_leaf_wots;

type ReplacementDigest = <Replacement as Scheme>::Digest;

const SK_SEED: [u8; 32] = [0x42; 32];
const PUB_SEED: [u8; 32] = [0x24; 32];
const LAYER: u32 = 1;
const TREE: u64 = 0x0123_4567_89ab_cdef;
const ADDRESS: u32 = 42;

fn replacement() -> Replacement {
    let pub_seed = Output::<ReplacementDigest>::from(PUB_SEED);
    let mut replacement = Replacement::from(&pub_seed);
    replacement.layer = LAYER;
    replacement.tree = TREE;
    replacement.address = ADDRESS;
    replacement
}

fn current_addresses() -> ([u32; 8], [u32; 8]) {
    let mut ltree_addr = [0u32; 8];
    let mut ots_addr = [0u32; 8];

    set_layer_addr(&mut ltree_addr, LAYER);
    set_tree_addr(&mut ltree_addr, TREE);
    set_type(&mut ltree_addr, XMSS_ADDR_TYPE_LTREE);
    set_ltree_addr(&mut ltree_addr, ADDRESS);

    set_layer_addr(&mut ots_addr, LAYER);
    set_tree_addr(&mut ots_addr, TREE);
    set_type(&mut ots_addr, XMSS_ADDR_TYPE_OTS);
    set_ots_addr(&mut ots_addr, ADDRESS);

    (ltree_addr, ots_addr)
}

fn current_public_key(
    params: &XmssParams,
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    ltree_addr: &mut [u32; 8],
    ots_addr: &mut [u32; 8],
) -> [u8; 32] {
    let mut leaf = [0u8; 32];
    gen_leaf_wots(params, &mut leaf, sk_seed, pub_seed, ltree_addr, ots_addr)
        .expect("fixed SHA-256 parameters should be valid");
    leaf
}

fn replacement_public_key() -> [u8; 32] {
    replacement()
        .verifying_key(&Output::<ReplacementDigest>::from(SK_SEED))
        .into()
}

/// Run with:
/// `cargo test --release -p xmss wots::benchmarks::public_key_generation -- --ignored --nocapture`
#[test]
#[ignore = "manual Criterion benchmark"]
fn public_key_generation() {
    let params = XmssSha2_10_256::xmss_params();
    let (mut ltree_addr, mut ots_addr) = current_addresses();
    let current_key =
        current_public_key(&params, &SK_SEED, &PUB_SEED, &mut ltree_addr, &mut ots_addr);
    let replacement_key = replacement_public_key();
    if current_key != replacement_key {
        eprintln!(
            "warning: the implementations produce different public keys for identical inputs; \
             this is a performance comparison, not yet a drop-in replacement"
        );
    }

    let replacement = replacement();
    let signing_key = Output::<ReplacementDigest>::from(SK_SEED);
    let mut criterion = Criterion::default()
        .sample_size(100)
        .warm_up_time(Duration::from_secs(2))
        .measurement_time(Duration::from_secs(5));
    let mut group = criterion.benchmark_group("WOTS+ public key from private key");

    group.bench_function("current xmss engine", |bencher| {
        bencher.iter(|| {
            black_box(current_public_key(
                black_box(&params),
                black_box(&SK_SEED),
                black_box(&PUB_SEED),
                black_box(&mut ltree_addr),
                black_box(&mut ots_addr),
            ));
        });
    });
    group.bench_function("wots crate", |bencher| {
        bencher.iter(|| {
            black_box(replacement.verifying_key(black_box(&signing_key)));
        });
    });

    group.finish();
    criterion.final_summary();
}
