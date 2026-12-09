//! GitHub accounts: authentication keys through the REST API, login check over SSH.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::authorized_keys::line_blob;
use crate::rollout::{Ctx, Stage, Target};
use crate::ssh_target::{host_key_stage, run_ssh};
use crate::{Error, Result};

const API: &str = "https://api.github.com";

pub struct GithubTarget {
    pub id: String,
    pub token_env: Option<String>,
    client: reqwest::Client,
}

#[derive(Deserialize, Debug)]
struct ApiKey {
    id: u64,
    key: String,
}

#[derive(Deserialize)]
struct User {
    login: String,
}

#[derive(Serialize)]
struct NewKey<'a> {
    title: &'a str,
    key: &'a str,
}

impl GithubTarget {
    pub fn new(id: String, token_env: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("rotator/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self { id, token_env, client }
    }

    /// `$token_env` if set, otherwise the GitHub CLI's token.
    async fn token(&self) -> Result<String> {
        if let Some(var) = &self.token_env {
            return std::env::var(var).map_err(|_| Error::Config(format!("environment variable {var} is not set")));
        }
        let out = Command::new("gh")
            .args(["auth", "token"])
            .output()
            .await
            .map_err(|_| Error::Config("no token: set token_env for this target or sign in with `gh auth login`".into()))?;
        let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if token.is_empty() {
            return Err(Error::Config("`gh auth token` returned nothing; run `gh auth login`".into()));
        }
        Ok(token)
    }

    async fn req(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder> {
        Ok(self
            .client
            .request(method, format!("{API}{path}"))
            .bearer_auth(self.token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28"))
    }

    async fn keys(&self) -> Result<Vec<ApiKey>> {
        let resp = self.req(reqwest::Method::GET, "/user/keys?per_page=100").await?.send().await?;
        Ok(check(resp).await?.json().await?)
    }
}

async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    Err(Error::Http(format!("{status}: {}", body.chars().take(200).collect::<String>())))
}

#[async_trait]
impl Target for GithubTarget {
    fn id(&self) -> &str {
        &self.id
    }

    async fn run(&self, stage: Stage, ctx: &Ctx) -> Result<String> {
        let (old, new) = (&ctx.old, &ctx.new);
        let dry = if ctx.dry_run { "[dry-run] " } else { "" };
        match stage {
            Stage::Connect => {
                let resp = self.req(reqwest::Method::GET, "/user").await?.send().await?;
                let user: User = check(resp).await?.json().await?;
                Ok(format!("{}: API token valid for @{}", self.id, user.login))
            }
            Stage::AddKey => {
                if self.keys().await?.iter().any(|k| line_blob(&k.key) == Some(new.blob())) {
                    return Ok(format!("{}: {} already on the account", self.id, new.id));
                }
                if !ctx.dry_run {
                    let title = format!("rotator {}", new.comment);
                    let body = NewKey { title: &title, key: &new.public_key };
                    let resp = self.req(reqwest::Method::POST, "/user/keys").await?.json(&body).send().await?;
                    check(resp).await?;
                }
                Ok(format!("{dry}{}: added {} as an authentication key", self.id, new.id))
            }
            Stage::Verify => {
                if ctx.dry_run {
                    return Ok(format!("{dry}{}: ssh -T skipped, key not installed", self.id));
                }
                let args = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-i", &new.path, "-T", "git@github.com"]
                    .map(String::from)
                    .to_vec();
                // `ssh -T git@github.com` exits 1 even on success; the greeting is on stderr.
                match run_ssh(args, "", None, "github.com").await {
                    Ok(_) => Ok(format!("{}: ssh -T with {} ok", self.id, new.id)),
                    Err(Error::Remote(msg)) if msg.contains("successfully authenticated") => {
                        Ok(format!("{}: {msg}", self.id))
                    }
                    Err(e) => Err(e),
                }
            }
            Stage::RemoveOld => {
                let keys = self.keys().await?;
                if !ctx.dry_run && !keys.iter().any(|k| line_blob(&k.key) == Some(new.blob())) {
                    return Err(Error::Lockout("new key is not on the account; old key kept".into()));
                }
                let stale: Vec<&ApiKey> = keys.iter().filter(|k| line_blob(&k.key) == Some(old.blob())).collect();
                if !ctx.dry_run {
                    for k in &stale {
                        let resp = self.req(reqwest::Method::DELETE, &format!("/user/keys/{}", k.id)).await?.send().await?;
                        check(resp).await?;
                    }
                }
                Ok(format!("{dry}{}: removed {} key(s) matching {}", self.id, stale.len(), old.id))
            }
            Stage::HostKey => host_key_stage("github.com", 22, None).await,
        }
    }
}
