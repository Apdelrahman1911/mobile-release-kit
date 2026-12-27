//! Three fixed calls to the already-open Desktop. No provider, candidate,
//! credential, prepared material or release executor exists in this client.
use super::*;
use crate::service_store_protocol as store;

#[path="installed_cli_store_prepare.rs"]
mod preparation;
pub(super) const COMMANDS: [&str; 5] = ["store-submit", "store-status", "store-cancel", "store-prepare", "store-start"];
enum Command {
    Preparation(preparation::Command),
    Submit {
        project: Id,
        instance: Id,
        grant: Id,
        review: Id,
    },
    Status(store::Query),
    Cancel(store::Query),
}
struct Parsed {
    command: Command,
    json: bool,
}
pub(super) fn recognizes(args: &[OsString]) -> bool {
    args.first()
        .and_then(|v| v.to_str())
        .is_some_and(|v| COMMANDS.contains(&v))
}
fn parse(args: &[OsString]) -> Result<Parsed, Error> {
    let mut words: Vec<&str> = args
        .iter()
        .map(|v| v.to_str().ok_or(Error::InvalidRequest))
        .collect::<Result<_, _>>()?;
    if words.iter().any(|v| v.len() > 64) {
        return Err(Error::InvalidRequest);
    }
    let json = words.last() == Some(&"--json");
    if json {
        words.pop();
    }
    let command = match words.as_slice() {
        ["store-submit", project, instance, grant, review, "--reviewed"] => Command::Submit {
            project: Id::parse(project)?,
            instance: Id::parse(instance)?,
            grant: Id::parse(grant)?,
            review: Id::parse(review)?,
        },
        [kind @ ("store-status" | "store-cancel"), project, instance, request] => {
            let q = store::Query {
                project_id: Id::parse(project)?,
                service_instance: Id::parse(instance)?,
                request_id: Id::parse(request)?,
            };
            if *kind == COMMANDS[1] {
                Command::Status(q)
            } else {
                Command::Cancel(q)
            }
        }
        ["store-prepare" | "store-start", ..] => Command::Preparation(preparation::parse(&words)?),
        _ => return Err(Error::InvalidRequest),
    };
    Ok(Parsed { command, json })
}
fn receipt(q: &store::Query) -> String {
    format!("Request {}\nCheck: mrk store-status {} {} {} --json\nStop: mrk store-cancel {} {} {} --json\n",
        q.request_id.as_str(), q.project_id.as_str(), q.service_instance.as_str(), q.request_id.as_str(),
        q.project_id.as_str(), q.service_instance.as_str(), q.request_id.as_str())
}
fn unconfirmed(q: &store::Query, error: Error, json: bool) -> Vec<u8> {
    if json {
        let value = serde_json::json!({"version":1,"ok":false,"error":error,"request":q,"doNotReplay":true,
            "message":"Store request outcome is not confirmed. Keep this request ID; check its status or cancel. Do not submit again."});
        let mut bytes = serde_json::to_vec(&value)
            .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"state_unknown\"}".to_vec());
        bytes.push(b'\n');
        bytes
    } else {
        format!(
            "Store request outcome is not confirmed. Do not submit again.\n{}",
            receipt(q)
        )
        .into_bytes()
    }
}
fn output(
    response: &p::Response,
    q: &store::Query,
    submitted: Option<(&Id, &Id)>,
    json: bool,
) -> Result<(u8, Vec<u8>), Error> {
    if let p::ResponseBody::Error(e) = response.response {
        return Err(e);
    }
    if submitted.is_none() && matches!(&response.response,p::ResponseBody::StorePreparation(_)) {
        return preparation::output(response,q,None,json);
    }
    let p::ResponseBody::StoreRequest(status) = &response.response else {
        return Err(Error::StateUnknown);
    };
    status.validate()?;
    if status.origin != *q
        || response.service_instance != q.service_instance
        || submitted
            .is_some_and(|(grant, review)| &status.grant_id != grant || &status.review_id != review)
    {
        return Err(Error::StateUnknown);
    }
    let code = match status.state {
        store::State::Unknown => 6,
        store::State::Refused
        | store::State::Cancelled
        | store::State::Expired
        | store::State::Failed => 5,
        _ => 0,
    };
    let bytes = if json {
        let mut bytes = p::encode_response(response)?;
        bytes.push(b'\n');
        bytes
    } else {
        let mut text = format!(
            "Store request: {:?}; {:?}.\n{}",
            status.state,
            status.settlement,
            receipt(q)
        );
        text.push_str("Only the exact separately approved Store review is delegated. Access/Prepare grants never authorize Execute or Reconcile. Receipts, recovery/readiness checkpoints and target matches do not authorize retry or prove public availability.\n");
        if let Some(release) = &status.review.release {
            text.push_str(&format!("Reviewed {:?} / {:?} ({:?}).\n", status.review.kind, release.mode, status.review.platform));
        }
        if let Some(result) = &status.result {
            match result {
                store::Report::Execute { release } | store::Report::Reconcile { release } => {
                    text.push_str(&format!("Semantic target: {:?}; {:?}; state {:?}. Receipt {}.\n", release.target, release.result, release.state, release.receipt_sha256));
                }
                _ => {}
            }
        }
        text.into_bytes()
    };
    Ok((code, bytes))
}
pub(super) fn run(args: Vec<OsString>) -> u8 {
    let json = args.iter().any(|v| v == "--json");
    let (code, bytes) = parse(&args)
        .and_then(execute)
        .unwrap_or_else(|e| (exit_code(e), error_bytes(e, json)));
    if std::io::stdout().write_all(&bytes).is_err() {
        6
    } else {
        code
    }
}
fn execute(options: Parsed) -> Result<(u8, Vec<u8>), Error> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let (q, submitted, body) = match options.command {
            Command::Preparation(command) => return preparation::execute(command,options.json),
            Command::Submit {
                project,
                instance,
                grant,
                review,
            } => {
                let q = store::Query {
                    project_id: project,
                    service_instance: instance,
                    request_id: Id::random()?,
                };
                // Public correlation only, emitted BEFORE the first transport
                // call. Even a lost socket/ACK never needs another Submit ID.
                std::io::stderr()
                    .write_all(receipt(&q).as_bytes())
                    .map_err(|_| Error::Unavailable)?;
                (
                    q.clone(),
                    Some((grant.clone(), review.clone())),
                    p::RequestBody::StoreSubmit(store::Submit {
                        origin: q,
                        grant_id: grant,
                        review_id: review,
                    }),
                )
            }
            Command::Status(q) => (q.clone(), None, p::RequestBody::StoreStatus(q)),
            Command::Cancel(q) => (q.clone(), None, p::RequestBody::StoreCancel(q)),
        };
        let result = (|| {
            let path = application_data()?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| Error::Unavailable)?;
            let request = p::Request {
                version: p::VERSION,
                request_id: Id::random()?,
                request: body,
            };
            let response = rt.block_on(crate::installed_cli_ipc::request(&path, &request))?;
            output(
                &response,
                &q,
                submitted.as_ref().map(|(a, b)| (a, b)),
                options.json,
            )
        })();
        match result {
            Ok(v) => Ok(v),
            Err(e) => Ok((6, unconfirmed(&q, e, options.json))),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = options;
        Err(Error::UnsupportedPlatform)
    }
}

#[cfg(test)]
#[path = "installed_cli_store_tests.rs"]
mod tests;
