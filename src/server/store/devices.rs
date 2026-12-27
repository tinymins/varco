//! A signed device challenge authorizes one controller run. The device's
//! private signing key never leaves it. A remembered grant still needs a fresh proof.
use super::{
    canonical, client_key, hex, random_id, AdmitError, AssistTicketRecord, ChangeError, Store,
    UserId, WorkspaceId, SETTING_CONSOLE_URL, SETTING_PUBLIC_ADDR,
};
use crate::credential::{generate_secret, server_host, wss_authority, Secret};
use crate::embed::TicketId;
use crate::proto::RejectReason;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use varco_core::device::{DevicePending, DeviceRequest};
use varco_core::store::{Client, DeviceOutcome, TicketGrant, TicketRole};

const WINDOW: i64 = 300;
const LEASE: i64 = 60;

pub fn valid_console_url(base: &str) -> bool {
    url::Url::parse(base).is_ok_and(|url| {
        url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https"
                || (url.scheme() == "http"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
    })
}

#[derive(Serialize)]
pub struct Request {
    id: String,
    code_id: String,
    device_id: String,
    hostname: String,
    platform: String,
    controller_ip: String,
    requested_at: i64,
    expires_at: i64,
    can_remember: bool,
    status: String,
}

#[derive(Deserialize)]
pub struct Decision {
    pub approve: bool,
    pub days: u32,
    pub confirmation_code: String,
}

#[derive(Serialize)]
pub struct Grant {
    id: String,
    code_id: String,
    device_id: String,
    hostname: String,
    platform: String,
    controller_ip: String,
    approver: String,
    granted_at: i64,
    days: u32,
    expires_at: Option<i64>,
}

impl Store {
    pub fn device_request(
        &self,
        workspace: WorkspaceId,
        id: &str,
        now: u64,
    ) -> Result<Request, ChangeError> {
        self.lock()
            .db
            .query_row(
                "SELECT r.id, t.code_id, r.device_id, r.hostname, r.platform, r.controller_ip,
                    r.requested_at, r.expires_at, r.can_remember,
                    CASE WHEN r.denied THEN 'denied' WHEN r.approver IS NOT NULL THEN 'approved'
                         WHEN r.expires_at <= ?3 OR c.expires_at <= ?3 THEN 'expired' ELSE 'pending' END
             FROM device_requests r JOIN managed_tickets t ON t.controller_ticket = r.ticket
             JOIN codes c ON c.id = t.code_id WHERE c.workspace_id = ?1 AND r.id = ?2",
                params![workspace, id, now as i64],
                |row| {
                    Ok(Request {
                        id: row.get(0)?,
                        code_id: row.get(1)?,
                        device_id: row.get(2)?,
                        hostname: row.get(3)?,
                        platform: row.get(4)?,
                        controller_ip: row.get(5)?,
                        requested_at: row.get(6)?,
                        expires_at: row.get(7)?,
                        can_remember: row.get(8)?,
                        status: row.get(9)?,
                    })
                },
            )
            .optional()?
            .ok_or(ChangeError::NotFound)
    }

    pub fn decide_device(
        &self,
        workspace: WorkspaceId,
        id: &str,
        user: UserId,
        decision: &Decision,
        now: u64,
    ) -> Result<String, ChangeError> {
        if !matches!(decision.days, 0 | 7 | 30) {
            return Err(ChangeError::Invalid("授权期限无效".into()));
        }
        let mut inner = self.lock();
        let tx = inner.db.transaction()?;
        let (hostname, confirmation, can_remember, pending): (String, String, bool, bool) = tx
            .query_row(
                "SELECT r.hostname, r.confirmation, r.can_remember,
                        NOT r.denied AND r.approver IS NULL AND r.expires_at > ?3
                        AND (c.expires_at IS NULL OR c.expires_at > ?3)
                 FROM device_requests r JOIN managed_tickets t ON t.controller_ticket = r.ticket
                 JOIN codes c ON c.id = t.code_id
                 WHERE c.workspace_id = ?1 AND r.id = ?2 AND EXISTS (
                     SELECT 1 FROM users WHERE id = ?4 AND (is_super OR EXISTS (
                        SELECT 1 FROM memberships WHERE user_id = ?4 AND workspace_id = ?1)))",
                params![workspace, id, now as i64, user],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .ok_or(ChangeError::NotFound)?;
        if !pending {
            return Err(ChangeError::Conflict("请求已处理或已过期".into()));
        }
        if decision.approve {
            if decision.confirmation_code != confirmation {
                return Err(ChangeError::Invalid("确认码不匹配".into()));
            }
            if !can_remember && decision.days != 0 {
                return Err(ChangeError::Invalid("此设备仅支持本次授权".into()));
            }
            // Concurrent approvals must not leave a second remembered grant
            // that could silently restore access after revocation.
            if decision.days != 0 {
                tx.execute(
                    "DELETE FROM device_requests WHERE days > 0 AND (ticket, device_id, device_key) =
                       (SELECT ticket, device_id, device_key FROM device_requests WHERE id = ?1)",
                    [id],
                )?;
            }
            let until = (decision.days > 0).then(|| now + u64::from(decision.days) * 86400);
            tx.execute(
                "UPDATE device_requests SET approver = ?2, granted_at = ?3, days = ?4,
                remember_until = ?5 WHERE id = ?1",
                params![id, user, now as i64, decision.days, until.map(|s| s as i64)],
            )?;
        } else {
            tx.execute("UPDATE device_requests SET denied = 1 WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(hostname)
    }

    pub fn device_grants(&self, workspace: WorkspaceId, now: u64) -> rusqlite::Result<Vec<Grant>> {
        let inner = self.lock();
        let mut statement = inner.db.prepare(
            "SELECT id, code_id, device_id, hostname, platform, controller_ip, username, granted_at,
                    days, remember_until FROM authorized_devices d
             WHERE workspace_id = ?1 AND (remember_until IS NULL OR remember_until > ?2) AND
               ((NOT activated AND expires_at > ?2) OR (activated AND (days > 0 OR EXISTS (
                   SELECT 1 FROM controller_sessions s WHERE s.request_id = d.id AND s.lease_until > ?2))))
             ORDER BY granted_at DESC, id")?;
        let rows = statement.query_map(params![workspace, now as i64], |row| {
            Ok(Grant {
                id: row.get(0)?,
                code_id: row.get(1)?,
                device_id: row.get(2)?,
                hostname: row.get(3)?,
                platform: row.get(4)?,
                controller_ip: row.get(5)?,
                approver: row.get(6)?,
                granted_at: row.get(7)?,
                days: row.get(8)?,
                expires_at: row.get(9)?,
            })
        })?;
        rows.collect()
    }

    pub fn revoke_device(&self, workspace: WorkspaceId, id: &str) -> Result<String, ChangeError> {
        self.lock()
            .db
            .query_row(
                "DELETE FROM device_requests WHERE id = ?2 AND id IN
                (SELECT id FROM authorized_devices WHERE workspace_id = ?1)
             RETURNING hostname",
                params![workspace, id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ChangeError::NotFound)
    }

    // Use only operator-configured addresses, never the headers of a visitor.
    fn console_url(&self) -> rusqlite::Result<Option<String>> {
        if let Some(url) = self.setting(SETTING_CONSOLE_URL)?.filter(|s| !s.is_empty()) {
            return Ok(Some(url));
        }
        let Some(addr) = self.setting(SETTING_PUBLIC_ADDR)? else {
            return Ok(None);
        };
        Ok(wss_authority(&addr)
            .or_else(|| server_host(&addr))
            .map(|host| format!("https://{host}")))
    }

    pub(super) fn device(
        &self,
        req: &DeviceRequest,
        peer: IpAddr,
        now: u64,
    ) -> Result<DeviceOutcome, AdmitError> {
        let invalid = || AdmitError::Reject(RejectReason::InvalidCredential);
        let record = self
            .redeem_assist_ticket(&req.ticket, now)?
            .filter(|record| record.controller)
            .ok_or_else(invalid)?;
        if self.blocked(record.workspace_id, "", Some(&req.device_id), peer, now)? {
            return Err(AdmitError::Reject(RejectReason::Removed));
        }
        let base = self
            .console_url()?
            .filter(|s| valid_console_url(s))
            .ok_or_else(invalid)?;
        let now = now as i64;
        let mut inner = self.lock();
        let tx = inner.db.transaction()?;
        let token = req
            .poll_token
            .clone()
            .unwrap_or_else(|| hex(&generate_secret()));
        let poll_hash = client_key(&token);
        let id = if req.poll_token.is_some() {
            let (id, denied, used, expires, approved): (String,bool,bool,i64,bool) = tx.query_row(
                "SELECT id, denied, activated, expires_at, approver IS NOT NULL FROM device_requests
                 WHERE poll_hash = ?1 AND ticket = ?2 AND device_id = ?3 AND device_key = ?4
                   AND hostname = ?5 AND platform = ?6 AND can_remember = ?7",
                params![poll_hash, req.ticket, req.device_id, req.public_key, req.hostname, req.platform, req.remember_supported],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))
            ).optional()?.ok_or_else(invalid)?;
            if denied {
                return Err(AdmitError::Reject(RejectReason::Removed));
            }
            if used {
                return Err(invalid());
            }
            if expires <= now {
                return Err(AdmitError::Reject(RejectReason::CodeExpired));
            }
            if approved {
                Some(id)
            } else {
                None
            }
        } else if req.remember_supported {
            tx.query_row(
                "SELECT id FROM authorized_devices WHERE ticket = ?1 AND device_id = ?2 AND device_key = ?3
                 AND activated AND remember_until > ?4",
                params![req.ticket,req.device_id,req.public_key,now], |row| row.get(0),
            ).optional()?
        } else {
            None
        };
        let outcome = if let Some(id) = id {
            let private_key = tx.query_row(
                "SELECT k.private_key FROM authorized_devices d JOIN managed_keys k ON k.code_id = d.code_id
                 WHERE d.id = ?1 AND (d.remember_until IS NULL OR d.remember_until > ?2)",
                params![id,now], |row| row.get(0),
            ).optional()?.ok_or_else(invalid)?;
            let session = random_id();
            let secret = generate_secret();
            tx.execute(
                "INSERT INTO controller_sessions (id, request_id, secret_hash, lease_until)
                        VALUES (?1,?2,?3,?4)",
                params![session, id, hex(&Sha256::digest(secret)), now + LEASE],
            )?;
            tx.execute(
                "UPDATE device_requests SET activated = 1 WHERE id = ?1",
                [&id],
            )?;
            DeviceOutcome::Granted(TicketGrant {
                workspace: record.workspace_id,
                code_id: controller_code(&record.code_id, &session),
                secret,
                role: TicketRole::Controller { private_key },
            })
        } else {
            if req.poll_token.is_none() {
                let code = format!("{:06}", rand::random_range(0..1_000_000));
                tx.execute(
                    "INSERT INTO device_requests
                     (id,ticket,device_id,device_key,hostname,platform,controller_ip,requested_at,
                      expires_at,can_remember,poll_hash,confirmation)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                    params![
                        hex(&generate_secret()[..16]),
                        req.ticket,
                        req.device_id,
                        req.public_key,
                        req.hostname,
                        req.platform,
                        canonical(peer).to_string(),
                        now,
                        now + WINDOW,
                        req.remember_supported,
                        poll_hash,
                        code
                    ],
                )?;
            }
            let pending = tx.query_row(
                "SELECT id, confirmation, expires_at-?2, (SELECT name FROM workspaces WHERE id = ?3)
                 FROM device_requests WHERE poll_hash = ?1",
                params![poll_hash,now,record.workspace_id], |row| {
                    let id: String = row.get(0)?;
                    Ok(DevicePending {
                        project: row.get(3)?,
                        url: format!("{base}/w/{}/devices?request={id}",record.workspace_id),
                        code: row.get(1)?,
                        poll_token: token,
                        expires_in: row.get(2)?,
                    })
                })?;
            DeviceOutcome::Pending(pending)
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Resolve a role-specific credential back to its Code for bans, limits
    /// and accounting. Neither managed role receives the ordinary Code secret.
    pub(super) fn network_credential(
        &self,
        secret: &Secret,
        client: Client<'_>,
        now: u64,
    ) -> rusqlite::Result<(Secret, Option<String>)> {
        let inner = self.lock();
        let db = &inner.db;
        let assistant = db
            .query_row(
                "SELECT c.secret, c.id FROM managed_tickets t JOIN codes c ON c.id = t.code_id
             WHERE t.assistant_secret = ?1",
                [secret],
                |row| Ok((row.get(0)?, Some(assistant_code(&row.get::<_, String>(1)?)))),
            )
            .optional()?;
        if let Some(assistant) = assistant {
            return Ok(assistant);
        }
        let controller = db.query_row(
            "SELECT c.secret,c.id,s.id FROM controller_sessions s JOIN authorized_devices d ON d.id = s.request_id
             JOIN codes c ON c.id = d.code_id
             WHERE s.secret_hash = ?1 AND d.device_id = ?2 AND s.lease_until > ?3
               AND (d.remember_until IS NULL OR d.remember_until > ?3) AND (s.client IS NULL OR s.client = ?4)",
            params![hex(&Sha256::digest(secret)),client.device,now as i64,client_key(client.client_id)],
            |row| Ok((row.get(0)?, row.get::<_,String>(1)?, row.get::<_,String>(2)?))
        ).optional()?;
        if let Some((base, code, session)) = controller {
            db.execute(
                "UPDATE controller_sessions SET client = ?2 WHERE id = ?1 AND client IS NULL",
                params![session, client_key(client.client_id)],
            )?;
            return Ok((base, Some(controller_code(&code, &session))));
        }
        Ok((*secret, None))
    }

    pub(super) fn renew_controller(
        &self,
        workspace: WorkspaceId,
        session: &str,
        client: Client<'_>,
        now: u64,
    ) -> rusqlite::Result<bool> {
        Ok(self.lock().db.execute(
            "UPDATE controller_sessions SET lease_until = ?6
             WHERE id = ?1 AND client = ?2 AND lease_until > ?3 AND request_id IN (
               SELECT id FROM authorized_devices WHERE workspace_id = ?4 AND device_id = ?5
               AND (remember_until IS NULL OR remember_until > ?3))",
            params![
                session,
                client_key(client.client_id),
                now as i64,
                workspace,
                client.device,
                now as i64 + LEASE
            ],
        )? == 1)
    }

    pub(super) fn refresh_controller(
        &self,
        ticket: &TicketId,
        session: &str,
        now: u64,
    ) -> rusqlite::Result<Option<String>> {
        self.lock().db.query_row(
            "SELECT k.private_key FROM controller_sessions s
             JOIN authorized_devices d ON d.id = s.request_id JOIN managed_keys k ON k.code_id = d.code_id
             WHERE s.id = ?1 AND d.ticket = ?2 AND s.lease_until > ?3
             AND (d.remember_until IS NULL OR d.remember_until > ?3)",
            params![session,ticket,now as i64], |row| row.get(0)).optional()
    }

    pub(super) fn assistant_secret(&self, record: &AssistTicketRecord) -> rusqlite::Result<Secret> {
        let inner = self.lock();
        inner.db.execute(
            "UPDATE managed_tickets SET assistant_secret = ?2
                          WHERE assist_ticket = ?1 AND assistant_secret IS NULL",
            params![record.ticket, generate_secret()],
        )?;
        inner.db.query_row(
            "SELECT assistant_secret FROM managed_tickets WHERE assist_ticket = ?1",
            [record.ticket],
            |row| row.get(0),
        )
    }
}

pub(super) fn assistant_code(code: &str) -> String {
    format!("{code}:assistant")
}

pub(super) fn controller_code(code: &str, session: &str) -> String {
    format!("{code}:controller:{session}")
}

pub(super) fn controller_session(code: &str) -> Option<&str> {
    code.split_once(":controller:").map(|(_, id)| id)
}
