use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jesseq_primitives::block::Block;
use jesseq_primitives::field::{F128b, F64b, gf128_mul, gf64_mul};
use jesseq_primitives::fp::{add_mod, mult_mod};
use jesseq_primitives::AesRng;

fn bench_block_xor(c: &mut Criterion) {
    let a = Block::make(0xDEADBEEF, 0xCAFEBABE);
    let b = Block::make(0x12345678, 0x9ABCDEF0);
    c.bench_function("block_xor", |bench| {
        bench.iter(|| black_box(a) ^ black_box(b))
    });
}

fn bench_gf128_mul(c: &mut Criterion) {
    let a = F128b::from_u128(0xDEADBEEFCAFEBABE);
    let b = F128b::from_u128(0x123456789ABCDEF0);
    c.bench_function("gf128_mul", |bench| {
        bench.iter(|| gf128_mul(black_box(a), black_box(b)))
    });
}

fn bench_gf64_mul(c: &mut Criterion) {
    let a = F64b::from_u64(0xDEADBEEF);
    let b = F64b::from_u64(0xCAFEBABE);
    c.bench_function("gf64_mul", |bench| {
        bench.iter(|| gf64_mul(black_box(a), black_box(b)))
    });
}

fn bench_fp61_add(c: &mut Criterion) {
    let a = 0x1234567890ABCDEFu64 & ((1u64 << 61) - 1);
    let b = 0xFEDCBA0987654321u64 & ((1u64 << 61) - 1);
    c.bench_function("fp61_add", |bench| {
        bench.iter(|| add_mod(black_box(a), black_box(b)))
    });
}

fn bench_fp61_mul(c: &mut Criterion) {
    let a = 0x1234567890ABCDEFu64 & ((1u64 << 61) - 1);
    let b = 0xFEDCBA0987654321u64 & ((1u64 << 61) - 1);
    c.bench_function("fp61_mul", |bench| {
        bench.iter(|| mult_mod(black_box(a), black_box(b)))
    });
}

fn bench_aes_rng(c: &mut Criterion) {
    let mut rng = AesRng::from_block(Block::make(0, 42));
    c.bench_function("aes_rng_block", |bench| {
        bench.iter(|| rng.next_block())
    });
}

criterion_group!(
    benches,
    bench_block_xor,
    bench_gf128_mul,
    bench_gf64_mul,
    bench_fp61_add,
    bench_fp61_mul,
    bench_aes_rng,
);
criterion_main!(benches);
