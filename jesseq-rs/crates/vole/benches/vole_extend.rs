use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jesseq_vole::params::LpnParameters;
use jesseq_vole::sender::VoleSender;
use jesseq_vole::receiver::VoleReceiver;

fn bench_vole_sender_extend(c: &mut Criterion) {
    let params = LpnParameters {
        n: 1000,
        t: 20,
        k: 100,
        log_bin_sz: 4,
        n_pre: 500,
        t_pre: 10,
        k_pre: 50,
        log_bin_sz_pre: 3,
    };
    let mut sender = VoleSender::new(params);
    sender.setup();

    c.bench_function("vole_sender_extend_100", |bench| {
        bench.iter(|| {
            let _ = sender.extend(black_box(100));
        })
    });
}

fn bench_vole_receiver_extend(c: &mut Criterion) {
    let params = LpnParameters {
        n: 1000,
        t: 20,
        k: 100,
        log_bin_sz: 4,
        n_pre: 500,
        t_pre: 10,
        k_pre: 50,
        log_bin_sz_pre: 3,
    };
    let mut receiver = VoleReceiver::new(params);
    receiver.setup();

    c.bench_function("vole_receiver_extend_100", |bench| {
        bench.iter(|| {
            let _ = receiver.extend(black_box(100));
        })
    });
}

criterion_group!(benches, bench_vole_sender_extend, bench_vole_receiver_extend);
criterion_main!(benches);
