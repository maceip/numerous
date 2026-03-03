use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jesseq_primitives::block::Block;
use jesseq_network::transport::MemoryChannel;
use jesseq_network::channel::Channel;

fn bench_memory_channel_blocks(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    c.bench_function("memory_channel_1000_blocks", |bench| {
        bench.iter(|| {
            rt.block_on(async {
                let (mut ch1, mut ch2) = MemoryChannel::pair();
                let block = Block::make(0xDEAD, 0xBEEF);

                let sender = tokio::spawn(async move {
                    for _ in 0..1000 {
                        ch1.send_block(black_box(block)).await.unwrap();
                    }
                });

                for _ in 0..1000 {
                    let _ = ch2.recv_block().await.unwrap();
                }
                sender.await.unwrap();
            })
        })
    });
}

criterion_group!(benches, bench_memory_channel_blocks);
criterion_main!(benches);
