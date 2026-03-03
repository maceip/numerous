//! Transport layer implementations.
//!
//! Provides concrete channel implementations over TCP (async via tokio)
//! and in-memory channels for testing.

use crate::channel::{Channel, ChannelError};
use crate::party::Party;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};

/// Async TCP channel wrapping a tokio TcpStream.
///
/// Replaces EMP-toolkit's `NetIO` class.
pub struct TcpChannel {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: BufWriter<tokio::net::tcp::OwnedWriteHalf>,
}

impl TcpChannel {
    /// Connect to a remote party (client-side).
    pub async fn connect(addr: &str) -> Result<Self, ChannelError> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer: BufWriter::new(write_half),
        })
    }

    /// Accept a connection (server-side).
    pub async fn accept(addr: &str) -> Result<Self, ChannelError> {
        let listener = TcpListener::bind(addr).await?;
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer: BufWriter::new(write_half),
        })
    }

    /// Establish a channel based on party role.
    pub async fn establish(party: Party, addr: &str) -> Result<Self, ChannelError> {
        match party {
            Party::Prover => Self::connect(addr).await,
            Party::Verifier => Self::accept(addr).await,
        }
    }
}

impl Channel for TcpChannel {
    async fn write_bytes(&mut self, data: &[u8]) -> Result<(), ChannelError> {
        self.writer.write_all(data).await?;
        Ok(())
    }

    async fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, ChannelError> {
        let mut buf = vec![0u8; len];
        self.reader.read_exact(&mut buf).await?;
        Ok(buf)
    }

    async fn flush(&mut self) -> Result<(), ChannelError> {
        self.writer.flush().await?;
        Ok(())
    }
}

/// In-memory channel pair for testing.
///
/// Uses tokio mpsc channels to simulate a bidirectional connection.
pub struct MemoryChannel {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    read_buf: Vec<u8>,
}

impl MemoryChannel {
    /// Create a pair of connected memory channels.
    pub fn pair() -> (Self, Self) {
        let (tx1, rx1) = tokio::sync::mpsc::unbounded_channel();
        let (tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
        (
            MemoryChannel { tx: tx1, rx: rx2, read_buf: Vec::new() },
            MemoryChannel { tx: tx2, rx: rx1, read_buf: Vec::new() },
        )
    }
}

impl Channel for MemoryChannel {
    async fn write_bytes(&mut self, data: &[u8]) -> Result<(), ChannelError> {
        self.tx.send(data.to_vec()).map_err(|_| ChannelError::Closed)?;
        Ok(())
    }

    async fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, ChannelError> {
        while self.read_buf.len() < len {
            let chunk = self.rx.recv().await.ok_or(ChannelError::Closed)?;
            self.read_buf.extend(chunk);
        }
        let result = self.read_buf[..len].to_vec();
        self.read_buf = self.read_buf[len..].to_vec();
        Ok(result)
    }

    async fn flush(&mut self) -> Result<(), ChannelError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jesseq_primitives::Block;

    #[tokio::test]
    async fn memory_channel_roundtrip() {
        let (mut ch1, mut ch2) = MemoryChannel::pair();
        let block = Block::make(0xDEAD, 0xBEEF);

        ch1.send_block(block).await.unwrap();
        let received = ch2.recv_block().await.unwrap();
        assert_eq!(block, received);
    }

    #[tokio::test]
    async fn memory_channel_u64() {
        let (mut ch1, mut ch2) = MemoryChannel::pair();

        ch1.send_u64(0x123456789ABCDEF0).await.unwrap();
        let received = ch2.recv_u64().await.unwrap();
        assert_eq!(received, 0x123456789ABCDEF0);
    }

    #[tokio::test]
    async fn memory_channel_bits() {
        let (mut ch1, mut ch2) = MemoryChannel::pair();

        ch1.send_bit(true).await.unwrap();
        ch1.send_bit(false).await.unwrap();
        assert!(ch2.recv_bit().await.unwrap());
        assert!(!ch2.recv_bit().await.unwrap());
    }
}
