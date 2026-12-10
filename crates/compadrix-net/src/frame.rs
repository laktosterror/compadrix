//! `u32` little-endian length-prefixed postcard frames.

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::NetError;

pub(crate) async fn write<W, T>(w: &mut W, msg: &T) -> Result<(), NetError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_bytes(w, &postcard::to_stdvec(msg)?).await
}

pub(crate) async fn write_bytes<W>(w: &mut W, bytes: &[u8]) -> Result<(), NetError>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(bytes.len()).map_err(|_| NetError::FrameTooLarge {
        got: bytes.len(),
        max: u32::MAX as usize,
    })?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(bytes).await?;
    Ok(())
}

pub(crate) async fn read<R, T>(r: &mut R, max: usize) -> Result<T, NetError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    Ok(postcard::from_bytes(&read_bytes(r, max).await?)?)
}

pub(crate) async fn read_bytes<R>(r: &mut R, max: usize) -> Result<Vec<u8>, NetError>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(NetError::FrameTooLarge { got: len, max });
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_and_limit() {
        let mut buf = Vec::new();
        write(&mut buf, &(7u32, "hello".to_owned())).await.unwrap();
        let v: (u32, String) = read(&mut buf.as_slice(), 64).await.unwrap();
        assert_eq!(v, (7, "hello".to_owned()));
        let err = read::<_, (u32, String)>(&mut buf.as_slice(), 2)
            .await
            .unwrap_err();
        assert!(matches!(err, NetError::FrameTooLarge { .. }));
    }
}
