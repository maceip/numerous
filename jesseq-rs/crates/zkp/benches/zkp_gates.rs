use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jesseq_primitives::block::Block;
use jesseq_zkp::auth::{AuthBool, AuthArith};
use jesseq_zkp::gates::{xor_gate, add_gate, mul_const_gate};

fn bench_xor_gate(c: &mut Criterion) {
    let a = AuthBool::new(Block::make(0x1234, 0x5678));
    let b = AuthBool::new(Block::make(0xABCD, 0xEF01));
    c.bench_function("xor_gate", |bench| {
        bench.iter(|| xor_gate(black_box(a), black_box(b)))
    });
}

fn bench_add_gate(c: &mut Criterion) {
    let a = AuthArith::new(42, 100);
    let b = AuthArith::new(58, 200);
    c.bench_function("add_gate", |bench| {
        bench.iter(|| add_gate(black_box(a), black_box(b)))
    });
}

fn bench_mul_const_gate(c: &mut Criterion) {
    let a = AuthArith::new(42, 100);
    c.bench_function("mul_const_gate", |bench| {
        bench.iter(|| mul_const_gate(black_box(a), black_box(7)))
    });
}

criterion_group!(benches, bench_xor_gate, bench_add_gate, bench_mul_const_gate);
criterion_main!(benches);
