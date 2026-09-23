mod secret;

use serde::Serialize;
use worker::*;

pub use secret::Secret;
use secret::StoreRequest;

const MAX_BODY_BYTES: usize = 100_000;
const MAX_CT_CHARS: usize = 90_000;
const IV_CHARS: usize = 16;
const SALT_CHARS: usize = 22;
const ALLOWED_TTLS: [u64; 3] = [3_600, 86_400, 604_800];
const TEST_TTL: u64 = 60;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Serialize)]
struct CreatedResponse {
    id: String,
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    let method = req.method();

    let res = if method == Method::Post && path == "/api/secret" {
        create(req, &env).await
    } else if method == Method::Post && path.starts_with("/api/secret/") && path.ends_with("/open") {
        let id = &path["/api/secret/".len()..path.len() - "/open".len()];
        open(&req, &env, id).await
    } else if matches!(method, Method::Get | Method::Head) && path.starts_with("/s/") {
        let mut url = req.url()?;
        url.set_path("/s.html");
        let mut page = env.assets("ASSETS")?.fetch(url.to_string(), None).await?;
        Response::from_html(page.text().await?)
    } else {
        Response::error("Not found", 404)
    }?;

    with_security_headers(res)
}

async fn create(mut req: Request, env: &Env) -> Result<Response> {
    if limited(&req, env, "CREATE_LIMITER").await? {
        return Response::error("Too many secrets created. Try again in a minute.", 429);
    }

    let bytes = req.bytes().await?;
    if bytes.len() > MAX_BODY_BYTES {
        return Response::error("Secret is too large", 413);
    }
    let body: StoreRequest = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(_) => return Response::error("Invalid request", 400),
    };

    let test_ttl_allowed = env.var("ALLOW_TEST_TTL").is_ok();
    let ttl_ok = ALLOWED_TTLS.contains(&body.ttl) || (test_ttl_allowed && body.ttl == TEST_TTL);
    let sealed = &body.sealed;
    let valid = ttl_ok
        && is_b64url(&sealed.ct, 1, MAX_CT_CHARS)
        && is_b64url(&sealed.iv, IV_CHARS, IV_CHARS)
        && sealed
            .salt
            .as_deref()
            .map_or(true, |s| is_b64url(s, SALT_CHARS, SALT_CHARS));
    if !valid {
        return Response::error("Invalid request", 400);
    }

    let namespace = env.durable_object("SECRETS")?;
    let id = namespace.unique_id()?;
    let hex_id = id.to_string();
    let stub = id.get_stub()?;

    let mut init = RequestInit::new();
    init.with_method(Method::Put)
        .with_body(Some(bytes.into()));
    let stored = stub
        .fetch_with_request(Request::new_with_init("https://secret/", &init)?)
        .await?;
    if stored.status_code() != 201 {
        return Response::error("Could not store secret", 500);
    }

    Response::from_json(&CreatedResponse { id: hex_id }).map(|r| r.with_status(201))
}

async fn open(req: &Request, env: &Env, id: &str) -> Result<Response> {
    if limited(req, env, "OPEN_LIMITER").await? {
        return Response::error("Too many attempts. Try again in a minute.", 429);
    }

    let gone = || Response::error("This secret was already opened or has expired", 404);
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return gone();
    }
    let namespace = env.durable_object("SECRETS")?;
    let Ok(object_id) = namespace.id_from_string(id) else {
        return gone();
    };

    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let mut res = object_id
        .get_stub()?
        .fetch_with_request(Request::new_with_init("https://secret/open", &init)?)
        .await?;
    if res.status_code() == 404 {
        return gone();
    }
    Response::ok(res.text().await?).and_then(|mut r| {
        r.headers_mut().set("Content-Type", "application/json")?;
        Ok(r)
    })
}

async fn limited(req: &Request, env: &Env, binding: &str) -> Result<bool> {
    let Ok(limiter) = env.rate_limiter(binding) else {
        return Ok(false);
    };
    let ip = req
        .headers()
        .get("CF-Connecting-IP")?
        .unwrap_or_else(|| "local".into());
    Ok(!limiter.limit(ip).await?.success)
}

fn is_b64url(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn with_security_headers(mut res: Response) -> Result<Response> {
    let h = res.headers_mut();
    h.set("Cache-Control", "no-store")?;
    h.set("Referrer-Policy", "no-referrer")?;
    h.set("X-Content-Type-Options", "nosniff")?;
    h.set("Content-Security-Policy", CSP)?;
    Ok(res)
}
