use std::{fmt, io, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    auth::AuthError,
    endpoint_agents::{self, AgentChannel, MAX_SNAPSHOT_BYTES},
};

const PROTOCOL: &str = "auditledger-agent/1";
const MAX_HEADER: usize = 4096;
const MAX_REPLY: usize = 131072;

pub(crate) trait FrameDispatch: Send + Sync + 'static {
    fn poll(
        &self,
        agent: &str,
        credential_sha256: &str,
        file_walk: bool,
    ) -> Result<Value, AuthError>;

    fn accept(
        &self,
        agent: &str,
        credential_sha256: &str,
        receipt: &str,
        payload: &[u8],
    ) -> Result<Value, AuthError>;
}

struct EndpointDispatch;

impl FrameDispatch for EndpointDispatch {
    fn poll(
        &self,
        agent: &str,
        credential_sha256: &str,
        file_walk: bool,
    ) -> Result<Value, AuthError> {
        endpoint_agents::poll(agent, credential_sha256, file_walk)
    }

    fn accept(
        &self,
        agent: &str,
        credential_sha256: &str,
        receipt: &str,
        payload: &[u8],
    ) -> Result<Value, AuthError> {
        endpoint_agents::accept_on_channel(
            agent,
            credential_sha256,
            receipt,
            payload,
            AgentChannel::Tls,
        )
    }
}

pub(crate) fn endpoint_dispatch() -> Arc<dyn FrameDispatch> {
    Arc::new(EndpointDispatch)
}

#[derive(Debug)]
enum Operation {
    Poll { file_walk: bool },
    Result { receipt: String, size: usize },
}

struct FramedRequest {
    agent: String,
    credential_sha256: String,
    operation: Operation,
}

impl fmt::Debug for FramedRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FramedRequest")
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

enum FrameError {
    Status(u16),
    Io(io::Error),
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn valid_receipt(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn parse_header(data: &[u8]) -> Result<FramedRequest, u16> {
    let frame: Value = serde_json::from_slice(data).map_err(|_| 400u16)?;
    let object = frame.as_object().ok_or(400u16)?;
    if object.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
        return Err(400);
    }
    let authorization = object
        .get("authorization")
        .and_then(Value::as_str)
        .ok_or(400u16)?;
    let (agent, credential_sha256) =
        endpoint_agents::credentials(authorization).map_err(|()| 401u16)?;
    let operation = object
        .get("operation")
        .and_then(Value::as_str)
        .ok_or(400u16)?;
    let size = object.get("size").and_then(Value::as_u64).ok_or(400u16)?;
    let operation = match operation {
        "poll" if size == 0 => Operation::Poll {
            file_walk: object.get("file_walk").and_then(Value::as_bool) == Some(true),
        },
        "result" if size > 0 => {
            let receipt = object
                .get("receipt")
                .and_then(Value::as_str)
                .ok_or(400u16)?;
            if !valid_receipt(receipt) {
                return Err(400);
            }
            if size > MAX_SNAPSHOT_BYTES as u64 {
                return Err(413);
            }
            Operation::Result {
                receipt: receipt.to_owned(),
                size: size as usize,
            }
        }
        _ => return Err(400),
    };
    Ok(FramedRequest {
        agent,
        credential_sha256,
        operation,
    })
}

async fn read_exact<S>(stream: &mut S, data: &mut [u8], deadline: Instant) -> Result<(), FrameError>
where
    S: AsyncRead + Unpin,
{
    timeout_at(deadline, stream.read_exact(data))
        .await
        .map_err(|_| {
            FrameError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "agent frame read timed out",
            ))
        })??;
    Ok(())
}

async fn read_request<S>(
    stream: &mut S,
    deadline: Instant,
) -> Result<(FramedRequest, Zeroizing<Vec<u8>>), FrameError>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 4];
    read_exact(stream, &mut length, deadline).await?;
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_HEADER).contains(&length) {
        return Err(FrameError::Status(400));
    }
    let mut header = Zeroizing::new(vec![0u8; length]);
    read_exact(stream, &mut header, deadline).await?;
    let request = parse_header(&header).map_err(FrameError::Status)?;
    let size = match &request.operation {
        Operation::Poll { .. } => 0,
        Operation::Result { size, .. } => *size,
    };
    let mut payload = Zeroizing::new(vec![0u8; size]);
    if size > 0 {
        read_exact(stream, &mut payload, deadline).await?;
    }
    Ok((request, payload))
}

async fn write_response<S>(stream: &mut S, response: &Value) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut encoded = crate::canonical::encode(response);
    if encoded.is_empty() || encoded.len() > MAX_REPLY {
        encoded = crate::canonical::encode(&json!({"status": 503}));
    }
    timeout(Duration::from_secs(10), async {
        stream
            .write_all(&(encoded.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&encoded).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "agent frame write timed out"))??;
    Ok(())
}

pub(crate) async fn serve<S>(mut stream: S, dispatcher: Arc<dyn FrameDispatch>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline = Instant::now() + Duration::from_secs(60);
    let response = match read_request(&mut stream, deadline).await {
        Ok((request, payload)) => {
            let result = tokio::task::spawn_blocking(move || {
                let result = match &request.operation {
                    Operation::Poll { file_walk } => {
                        dispatcher.poll(&request.agent, &request.credential_sha256, *file_walk)
                    }
                    Operation::Result { receipt, .. } => dispatcher.accept(
                        &request.agent,
                        &request.credential_sha256,
                        receipt,
                        &payload,
                    ),
                };
                result
            })
            .await;
            match result {
                Ok(Ok(reply)) => json!({"status": 200, "reply": reply}),
                Ok(Err(error)) => {
                    let status = crate::web_auth::error_details(&error).0.as_u16();
                    json!({"status": status})
                }
                Err(_) => json!({"status": 503}),
            }
        }
        Err(FrameError::Status(status)) => json!({"status": status}),
        Err(FrameError::Io(error)) => return Err(error),
    };
    write_response(&mut stream, &response).await
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::auth::AuthError;

    const AGENT: &str = "123e4567-e89b-12d3-a456-426614174000";
    const RECEIPT: &str = "123e4567-e89b-12d3-a456-426614174001";
    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Poll {
            agent: String,
            credential_sha256: String,
            file_walk: bool,
        },
        Accept {
            agent: String,
            credential_sha256: String,
            receipt: String,
            payload: Vec<u8>,
        },
    }

    #[derive(Default)]
    struct Dispatcher {
        calls: Mutex<Vec<Call>>,
    }

    impl FrameDispatch for Dispatcher {
        fn poll(
            &self,
            agent: &str,
            credential_sha256: &str,
            file_walk: bool,
        ) -> Result<Value, AuthError> {
            self.calls.lock().unwrap().push(Call::Poll {
                agent: agent.into(),
                credential_sha256: credential_sha256.into(),
                file_walk,
            });
            Ok(json!({"request": RECEIPT}))
        }

        fn accept(
            &self,
            agent: &str,
            credential_sha256: &str,
            receipt: &str,
            payload: &[u8],
        ) -> Result<Value, AuthError> {
            self.calls.lock().unwrap().push(Call::Accept {
                agent: agent.into(),
                credential_sha256: credential_sha256.into(),
                receipt: receipt.into(),
                payload: payload.to_vec(),
            });
            Ok(json!({"saved": true, "continuation": true}))
        }
    }

    fn authorization() -> String {
        format!("Bearer {AGENT}.{TOKEN}")
    }

    async fn exchange(packet: Vec<u8>, dispatcher: Arc<dyn FrameDispatch>) -> io::Result<Value> {
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(serve(server, dispatcher));
        client.write_all(&packet).await?;
        client.shutdown().await?;
        let mut length = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut length))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "framed test timed out"))??;
        let length = u32::from_be_bytes(length) as usize;
        assert!((1..=MAX_REPLY).contains(&length));
        let mut response = vec![0u8; length];
        client.read_exact(&mut response).await?;
        task.await??;
        Ok(serde_json::from_slice(&response).unwrap())
    }

    fn packet(header: Value, payload: &[u8]) -> Vec<u8> {
        let header = serde_json::to_vec(&header).unwrap();
        let mut packet = Vec::with_capacity(4 + header.len() + payload.len());
        packet.extend_from_slice(&(header.len() as u32).to_be_bytes());
        packet.extend_from_slice(&header);
        packet.extend_from_slice(payload);
        packet
    }

    #[tokio::test]
    async fn linux_poll_result_and_receipts_share_the_endpoint_contract() {
        let dispatcher = Arc::new(Dispatcher::default());
        let poll = exchange(
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                    "operation": "poll", "size": 0, "file_walk": true}),
                &[],
            ),
            dispatcher.clone(),
        )
        .await
        .unwrap();
        assert_eq!(poll, json!({"status": 200, "reply": {"request": RECEIPT}}));

        let payload = b"\x1f\x8bold-linux-agent-payload";
        let result = exchange(
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                    "operation": "result", "size": payload.len(), "receipt": RECEIPT}),
                payload,
            ),
            dispatcher.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            result,
            json!({"status": 200, "reply": {"saved": true, "continuation": true}})
        );

        let (_, digest) = crate::endpoint_agents::credentials(&authorization()).unwrap();
        assert_eq!(
            dispatcher.calls.lock().unwrap().as_slice(),
            [
                Call::Poll {
                    agent: AGENT.into(),
                    credential_sha256: digest.clone(),
                    file_walk: true,
                },
                Call::Accept {
                    agent: AGENT.into(),
                    credential_sha256: digest.clone(),
                    receipt: RECEIPT.into(),
                    payload: payload.to_vec(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn malformed_and_oversized_frames_are_rejected_without_dispatch() {
        let valid = || {
            json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "poll", "size": 0})
        };
        let cases = vec![
            0u32.to_be_bytes().to_vec(),
            4097u32.to_be_bytes().to_vec(),
            u32::MAX.to_be_bytes().to_vec(),
            {
                let header = b"{not-json";
                let mut packet = (header.len() as u32).to_be_bytes().to_vec();
                packet.extend_from_slice(header);
                packet
            },
            packet(
                json!({"protocol": "other", "authorization": authorization(),
                "operation": "poll", "size": 0}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": 42,
                "operation": "poll", "size": 0}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": "invalid-secret",
                "operation": "poll", "size": 0}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "unknown", "size": 0}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "poll", "size": -1}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "poll", "size": true}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "poll", "size": 1}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "result", "size": 0, "receipt": RECEIPT}),
                &[],
            ),
            packet(
                json!({"protocol": PROTOCOL, "authorization": authorization(),
                "operation": "result", "size": 1, "receipt": "not-a-uuid"}),
                &[1],
            ),
        ];
        let mut oversized = valid();
        oversized["operation"] = json!("result");
        oversized["size"] = json!(MAX_SNAPSHOT_BYTES + 1);
        oversized["receipt"] = json!(RECEIPT);
        let oversized_packet = packet(oversized, &[]);

        for (index, case) in cases.into_iter().enumerate() {
            let dispatcher = Arc::new(Dispatcher::default());
            let expected = if index == 6 { 401 } else { 400 };
            let response = exchange(case, dispatcher.clone()).await.unwrap();
            assert_eq!(response, json!({"status": expected}), "case {index}");
            assert!(dispatcher.calls.lock().unwrap().is_empty(), "case {index}");
        }
        let dispatcher = Arc::new(Dispatcher::default());
        assert_eq!(
            exchange(oversized_packet, dispatcher.clone())
                .await
                .unwrap(),
            json!({"status": 413})
        );
        assert!(dispatcher.calls.lock().unwrap().is_empty());
    }

    struct Failing(fn() -> AuthError);

    impl FrameDispatch for Failing {
        fn poll(&self, _: &str, _: &str, _: bool) -> Result<Value, AuthError> {
            Err((self.0)())
        }

        fn accept(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<Value, AuthError> {
            Err((self.0)())
        }
    }

    #[tokio::test]
    async fn framed_errors_keep_existing_http_and_retry_statuses() {
        for (error, status) in [
            ((|| AuthError::Invalid) as fn() -> AuthError, 401),
            (|| AuthError::Conflict("closed"), 409),
            (|| AuthError::InvalidInput("bad snapshot".into()), 422),
            (|| AuthError::Unavailable, 503),
        ] {
            let response = exchange(
                packet(
                    json!({"protocol": PROTOCOL, "authorization": authorization(),
                        "operation": "poll", "size": 0}),
                    &[],
                ),
                Arc::new(Failing(error)),
            )
            .await
            .unwrap();
            assert_eq!(response, json!({"status": status}));
        }
    }

    #[test]
    fn framed_request_debug_redacts_authorization_and_credential_material() {
        let header = serde_json::to_vec(&json!({
            "protocol": PROTOCOL, "authorization": authorization(),
            "operation": "result", "size": 1, "receipt": RECEIPT
        }))
        .unwrap();
        let request = parse_header(&header).unwrap();
        let debug = format!("{request:?}");
        let (_, credential_sha256) = crate::endpoint_agents::credentials(&authorization()).unwrap();
        assert!(!debug.contains(TOKEN));
        assert!(!debug.contains("authorization"));
        assert!(!debug.contains("credential_sha256"));
        assert!(!debug.contains(&credential_sha256));
        assert!(debug.contains("Result"));
    }
}
