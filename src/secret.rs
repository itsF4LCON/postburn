use serde::{Deserialize, Serialize};
use worker::*;

const KEY: &str = "sealed";

#[derive(Serialize, Deserialize)]
pub struct Sealed {
    pub ct: String,
    pub iv: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

#[derive(Deserialize)]
pub struct StoreRequest {
    #[serde(flatten)]
    pub sealed: Sealed,
    pub ttl: u64,
}

#[durable_object]
pub struct Secret {
    state: State,
}

impl DurableObject for Secret {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let storage = self.state.storage();
        match (req.method(), req.path().as_str()) {
            (Method::Put, "/") => {
                if storage.get::<Sealed>(KEY).await?.is_some() {
                    return Response::error("Conflict", 409);
                }
                let body: StoreRequest = req.json().await?;
                storage.put(KEY, &body.sealed).await?;
                storage.set_alarm((body.ttl * 1000) as i64).await?;
                Response::empty().map(|r| r.with_status(201))
            }
            (Method::Post, "/open") => match storage.get::<Sealed>(KEY).await? {
                Some(sealed) => {
                    storage.delete_alarm().await?;
                    storage.delete_all().await?;
                    Response::from_json(&sealed)
                }
                None => Response::error("Not found", 404),
            },
            _ => Response::error("Not found", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::empty()
    }
}
