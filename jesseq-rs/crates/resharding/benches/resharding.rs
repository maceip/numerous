use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jesseq_resharding::node::ClusterConfig;
use jesseq_resharding::polynomial::Polynomial;
use jesseq_resharding::sharing::ZeroSharing;
use jesseq_resharding::protocol::ReshardingProtocol;

fn bench_polynomial_evaluate(c: &mut Criterion) {
    let poly = Polynomial::random_with_constant(42, 10);
    c.bench_function("poly_evaluate_deg10", |bench| {
        bench.iter(|| poly.evaluate(black_box(7)))
    });
}

fn bench_zero_sharing_generate(c: &mut Criterion) {
    let zs = ZeroSharing::new(5);
    c.bench_function("zero_sharing_10_nodes", |bench| {
        bench.iter(|| zs.generate(black_box(10)))
    });
}

fn bench_interpolation(c: &mut Criterion) {
    let points: Vec<(u64, u64)> = (1..=10).map(|i| (i, i * 7 + 3)).collect();
    c.bench_function("interpolate_10_points", |bench| {
        bench.iter(|| Polynomial::interpolate(black_box(&points)))
    });
}

fn bench_add_node(c: &mut Criterion) {
    c.bench_function("resharding_add_node", |bench| {
        bench.iter(|| {
            let config = ClusterConfig::new(vec![1, 2, 3, 4, 5], 2);
            let mut proto = ReshardingProtocol::new(config);
            proto.add_node(black_box(6))
        })
    });
}

criterion_group!(
    benches,
    bench_polynomial_evaluate,
    bench_zero_sharing_generate,
    bench_interpolation,
    bench_add_node,
);
criterion_main!(benches);
