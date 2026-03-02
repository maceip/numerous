//! Async channel trait for two-party communication.
//!
//! Replaces EMP-toolkit's synchronous `NetIO` with an async trait
//! compatible with swanky's `AbstractChannel`.

use jesseq_primitives::block::Block;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ChannelError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Channel closed")]
    Closed,
    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Async channel trait for MPC communication.
///
/// Provides byte-level and typed communication primitives.
/// Designed to wrap both TCP streams and in-memory channels.
#[allow(async_fn_in_trait)]
pub trait Channel: Send {
    /// Write raw bytes.
    async fn write_bytes(&mut self, data: &[u8]) -> Result<(), ChannelError>;

    /// Read exactly `len` bytes.
    async fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, ChannelError>;

    /// Flush the write buffer.
    async fn flush(&mut self) -> Result<(), ChannelError>;

    /// Send a Block.
    async fn send_block(&mut self, block: Block) -> Result<(), ChannelError> {
        self.write_bytes(&block.to_bytes()).await
    }

    /// Receive a Block.
    async fn recv_block(&mut self) -> Result<Block, ChannelError> {
        let data = self.read_bytes(16).await?;
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&data);
        Ok(Block::from_bytes(bytes))
    }

    /// Send a u64.
    async fn send_u64(&mut self, val: u64) -> Result<(), ChannelError> {
        self.write_bytes(&val.to_le_bytes()).await
    }

    /// Receive a u64.
    async fn recv_u64(&mut self) -> Result<u64, ChannelError> {
        let data = self.read_bytes(8).await?;
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&data);
        Ok(u64::from_le_bytes(bytes))
    }

    /// Send a single bit (as a byte).
    async fn send_bit(&mut self, bit: bool) -> Result<(), ChannelError> {
        self.write_bytes(&[bit as u8]).await
    }

    /// Receive a single bit.
    async fn recv_bit(&mut self) -> Result<bool, ChannelError> {
        let data = self.read_bytes(1).await?;
        Ok(data[0] != 0)
    }
}

/// Synchronous channel for testing (wraps vecs).
pub struct SyncChannel {
    pub send_buf: Vec<u8>,
    pub recv_buf: Vec<u8>,
    recv_pos: usize,
}

impl SyncChannel {
    pub fn new(recv_data: Vec<u8>) -> Self {
        Self {
            send_buf: Vec::new(),
            recv_buf: recv_data,
            recv_pos: 0,
        }
    }

    pub fn write_bytes_sync(&mut self, data: &[u8]) {
        self.send_buf.extend_from_slice(data);
    }

    pub fn read_bytes_sync(&mut self, len: usize) -> Result<Vec<u8>, ChannelError> {
        if self.recv_pos + len > self.recv_buf.len() {
            return Err(ChannelError::Closed);
        }
        let data = self.recv_buf[self.recv_pos..self.recv_pos + len].to_vec();
        self.recv_pos += len;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_channel_roundtrip() {
        let data = vec![1, 2, 3, 4, 5];
        let mut ch = SyncChannel::new(data.clone());

        let read = ch.read_bytes_sync(5).unwrap();
        assert_eq!(read, data);

        ch.write_bytes_sync(&[10, 20, 30]);
        assert_eq!(ch.send_buf, vec![10, 20, 30]);
    }

    #[test]
    fn sync_channel_closed() {
        let mut ch = SyncChannel::new(vec![1, 2]);
        assert!(ch.read_bytes_sync(3).is_err());
    }
}
