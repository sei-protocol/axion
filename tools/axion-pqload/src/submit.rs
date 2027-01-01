use std::collections::HashSet;
use std::future::Future;

use jsonrpsee::core::client::{generate_batch_id_range, ClientT, Error, MiddlewareBatchResponse};
use jsonrpsee::core::middleware::{
    Batch, BatchEntry, Notification, Request, RpcServiceBuilder, RpcServiceT,
};
use jsonrpsee::types::{ErrorObject, Id, Response, ResponsePayload};

pub(super) fn client(port: u16) -> Result<impl ClientT + Clone, String> {
    crate::run::http()
        .set_rpc_middleware(RpcServiceBuilder::new().layer_fn(Complete))
        .build(format!("http://127.0.0.1:{port}"))
        .map_err(|e| e.to_string())
}

// jsonrpsee 0.25 sizes the ID lookup by the response length. A missing
// middle ID would discard even the valid replies after it. Supply the
// client's own missing-entry marker before it indexes the responses.
#[derive(Clone)]
struct Complete<S>(S);

impl<S: RpcServiceT<BatchResponse = Result<MiddlewareBatchResponse, Error>>> RpcServiceT
    for Complete<S>
{
    type MethodResponse = S::MethodResponse;
    type NotificationResponse = S::NotificationResponse;
    type BatchResponse = S::BatchResponse;

    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        self.0.call(req)
    }

    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.0.notification(n)
    }

    fn batch<'a>(
        &self,
        requests: Batch<'a>,
    ) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        let count = requests.len();
        let first = match requests.iter().next() {
            Some(Ok(BatchEntry::Call(req))) => req.id.as_number().copied(),
            _ => None,
        };
        let response = self.0.batch(requests);
        async move {
            let mut replies = response.await?;
            if let Some(first) = first.filter(|_| replies.len() < count) {
                let ids = generate_batch_id_range(Id::Number(first), count as u64)?;
                let seen: HashSet<_> = replies
                    .iter()
                    .filter_map(|r| r.id().as_number().copied())
                    .collect();
                for id in ids.filter(|id| !seen.contains(id)) {
                    let error = ResponsePayload::error(ErrorObject::borrowed(0, "", None));
                    replies.push(Response::new(error, Id::Number(id)).into());
                }
            }
            Ok(replies)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee::core::params::BatchRequestBuilder;
    use serde_json::{json, Value};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[tokio::test]
    async fn keeps_out_of_order_http_replies_around_a_missing_id() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = client(listener.local_addr().unwrap().port()).unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut size = 0;
            for line in reader.by_ref().lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                if let Some(len) = line.to_lowercase().strip_prefix("content-length:") {
                    size = len.trim().parse().unwrap();
                }
            }
            let mut bytes = vec![0; size];
            reader.read_exact(&mut bytes).unwrap();
            let requests: Value = serde_json::from_slice(&bytes).unwrap();
            let body = json!([
                {"jsonrpc":"2.0","id":requests[2]["id"],"error":{"code":-32000,"message":"refused"}},
                {"jsonrpc":"2.0","id":requests[0]["id"],"result":true}
            ]).to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let mut batch = BatchRequestBuilder::new();
        for i in 0..3 {
            batch.insert("eth_sendRawTransaction", [i]).unwrap();
        }
        let mut answers = rpc.batch_request::<bool>(batch).await.unwrap().into_iter();
        server.join().unwrap();
        assert_eq!(answers.next().unwrap(), Ok(true));
        assert_eq!(answers.next().unwrap().unwrap_err().code(), 0);
        assert_eq!(answers.next().unwrap().unwrap_err().message(), "refused");
        assert!(answers.next().is_none());
    }
}
